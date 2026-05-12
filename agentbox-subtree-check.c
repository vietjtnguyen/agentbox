#define _GNU_SOURCE

#include <errno.h>
#include <ftw.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

typedef struct MountList {
  char **items;
  size_t size;
  size_t capacity;
} MountList;

static char *root_real = NULL;
static size_t root_len = 0;
static unsigned long issue_count = 0;
static MountList mount_list = {0};

static void usage(const char *prog) {
  fprintf(stderr,
    "Usage:\n"
    "  %s PATH\n"
    "\n"
    "Checks whether PATH is a conservative pure subtree suitable for\n"
    "bind-mounting into a container.\n"
    "\n"
    "Fails on:\n"
    "  - symlinks that resolve outside PATH\n"
    "  - dangling or unresolvable symlinks\n"
    "  - nested mount points under PATH\n"
    "  - device nodes\n"
    "  - FIFOs and sockets\n"
    "  - regular files with link count > 1\n",
    prog);
}

static void report_issue(const char *kind, const char *path, const char *detail) {
  issue_count++;

  if (detail != NULL && detail[0] != '\0') {
    printf("FAIL: %-18s %s -> %s\n", kind, path, detail);
  } else {
    printf("FAIL: %-18s %s\n", kind, path);
  }
}

static bool path_is_inside_root(const char *path) {
  return strcmp(path, root_real) == 0 ||
         (strncmp(path, root_real, root_len) == 0 && path[root_len] == '/');
}

static bool path_is_strictly_inside_root(const char *path) {
  return strncmp(path, root_real, root_len) == 0 && path[root_len] == '/';
}

static void free_mount_list(void) {
  for (size_t i = 0; i < mount_list.size; ++i) {
    free(mount_list.items[i]);
  }

  free(mount_list.items);
  mount_list.items = NULL;
  mount_list.size = 0;
  mount_list.capacity = 0;
}

static bool append_mount(char *path) {
  if (mount_list.size == mount_list.capacity) {
    size_t new_capacity = mount_list.capacity == 0 ? 16 : mount_list.capacity * 2;
    char **new_items = realloc(mount_list.items, new_capacity * sizeof(char *));

    if (new_items == NULL) {
      return false;
    }

    mount_list.items = new_items;
    mount_list.capacity = new_capacity;
  }

  mount_list.items[mount_list.size++] = path;
  return true;
}

static bool is_known_mount_point(const char *path) {
  for (size_t i = 0; i < mount_list.size; ++i) {
    if (strcmp(path, mount_list.items[i]) == 0) {
      return true;
    }
  }

  return false;
}

static char *decode_mountinfo_path(const char *encoded) {
  size_t len = strlen(encoded);
  char *decoded = malloc(len + 1);

  if (decoded == NULL) {
    return NULL;
  }

  size_t out = 0;

  for (size_t in = 0; in < len; ++in) {
    if (encoded[in] == '\\' &&
        in + 3 < len &&
        encoded[in + 1] >= '0' && encoded[in + 1] <= '7' &&
        encoded[in + 2] >= '0' && encoded[in + 2] <= '7' &&
        encoded[in + 3] >= '0' && encoded[in + 3] <= '7') {
      int value =
        (encoded[in + 1] - '0') * 64 +
        (encoded[in + 2] - '0') * 8 +
        (encoded[in + 3] - '0');

      decoded[out++] = (char)value;
      in += 3;
    } else {
      decoded[out++] = encoded[in];
    }
  }

  decoded[out] = '\0';
  return decoded;
}

static bool load_mount_points(void) {
  FILE *file = fopen("/proc/self/mountinfo", "re");

  if (file == NULL) {
    perror("fopen /proc/self/mountinfo");
    return false;
  }

  char *line = NULL;
  size_t capacity = 0;
  bool ok = true;

  while (getline(&line, &capacity, file) != -1) {
    char *save = NULL;
    char *field = strtok_r(line, " ", &save);

    /*
      mountinfo fields:
        1 mount ID
        2 parent ID
        3 major:minor
        4 root
        5 mount point
    */
    for (int field_index = 1; field != NULL && field_index < 5; ++field_index) {
      field = strtok_r(NULL, " ", &save);
    }

    if (field == NULL) {
      continue;
    }

    char *decoded = decode_mountinfo_path(field);

    if (decoded == NULL) {
      ok = false;
      break;
    }

    char *resolved = realpath(decoded, NULL);
    free(decoded);

    if (resolved == NULL) {
      /*
        Mount points should normally resolve. If one does not, ignore it for
        this audit rather than failing the whole program.
      */
      continue;
    }

    if (path_is_inside_root(resolved)) {
      if (!append_mount(resolved)) {
        free(resolved);
        ok = false;
        break;
      }
    } else {
      free(resolved);
    }
  }

  free(line);
  fclose(file);
  return ok;
}

static char *dirname_dup(const char *path) {
  char *copy = strdup(path);

  if (copy == NULL) {
    return NULL;
  }

  char *slash = strrchr(copy, '/');

  if (slash == NULL) {
    strcpy(copy, ".");
  } else if (slash == copy) {
    slash[1] = '\0';
  } else {
    *slash = '\0';
  }

  return copy;
}

static char *join_path(const char *a, const char *b) {
  size_t a_len = strlen(a);
  size_t b_len = strlen(b);
  bool need_slash = a_len > 0 && a[a_len - 1] != '/';

  size_t total = a_len + (need_slash ? 1 : 0) + b_len + 1;
  char *joined = malloc(total);

  if (joined == NULL) {
    return NULL;
  }

  snprintf(joined, total, "%s%s%s", a, need_slash ? "/" : "", b);
  return joined;
}

static void check_symlink(const char *path, const struct stat *sb) {
  size_t buffer_size = sb->st_size > 0 ? (size_t)sb->st_size + 1 : 4096;
  char *target = malloc(buffer_size);

  if (target == NULL) {
    report_issue("internal-error", path, "malloc failed while reading symlink");
    return;
  }

  ssize_t len = readlink(path, target, buffer_size - 1);

  if (len < 0) {
    char detail[256];
    snprintf(detail, sizeof(detail), "readlink failed: %s", strerror(errno));
    report_issue("bad-symlink", path, detail);
    free(target);
    return;
  }

  target[len] = '\0';

  char *candidate = NULL;

  if (target[0] == '/') {
    candidate = strdup(target);
  } else {
    char *dir = dirname_dup(path);

    if (dir != NULL) {
      candidate = join_path(dir, target);
      free(dir);
    }
  }

  if (candidate == NULL) {
    report_issue("internal-error", path, "malloc failed while resolving symlink");
    free(target);
    return;
  }

  char *resolved = realpath(candidate, NULL);

  if (resolved == NULL) {
    char detail[PATH_MAX + 256];
    snprintf(detail, sizeof(detail),
      "%s resolves through %s, but realpath failed: %s",
      target,
      candidate,
      strerror(errno));

    report_issue("dangling-symlink", path, detail);
    free(candidate);
    free(target);
    return;
  }

  if (!path_is_inside_root(resolved)) {
    char detail[PATH_MAX * 2 + 64];
    snprintf(detail, sizeof(detail), "%s resolves to %s", target, resolved);
    report_issue("symlink-escape", path, detail);
  }

  free(resolved);
  free(candidate);
  free(target);
}

static int walk_callback(
  const char *path,
  const struct stat *sb,
  int typeflag,
  struct FTW *ftwbuf
) {
  (void)ftwbuf;

  if (path_is_strictly_inside_root(path) && is_known_mount_point(path)) {
    report_issue("nested-mount", path, "");

    if (S_ISDIR(sb->st_mode)) {
      return FTW_SKIP_SUBTREE;
    }
  }

  if (typeflag == FTW_SL || typeflag == FTW_SLN) {
    check_symlink(path, sb);
    return FTW_CONTINUE;
  }

  if (S_ISBLK(sb->st_mode) || S_ISCHR(sb->st_mode)) {
    report_issue("device-node", path, "");
  }

  if (S_ISFIFO(sb->st_mode)) {
    report_issue("fifo", path, "");
  }

  if (S_ISSOCK(sb->st_mode)) {
    report_issue("socket", path, "");
  }

  if (S_ISREG(sb->st_mode) && sb->st_nlink > 1) {
    char detail[256];
    snprintf(detail, sizeof(detail),
      "link_count=%lu inode=%lu device=%lu",
      (unsigned long)sb->st_nlink,
      (unsigned long)sb->st_ino,
      (unsigned long)sb->st_dev);

    report_issue("hardlink-risk", path, detail);
  }

  return FTW_CONTINUE;
}

int main(int argc, char **argv) {
  if (argc != 2) {
    usage(argv[0]);
    return 2;
  }

  const char *input = argv[1];

  struct stat root_stat;

  if (stat(input, &root_stat) != 0) {
    perror("stat root");
    return 2;
  }

  if (!S_ISDIR(root_stat.st_mode)) {
    fprintf(stderr, "ERROR: not a directory: %s\n", input);
    return 2;
  }

  root_real = realpath(input, NULL);

  if (root_real == NULL) {
    perror("realpath root");
    return 2;
  }

  root_len = strlen(root_real);

  printf("Checking subtree:\n");
  printf("  %s\n\n", root_real);

  if (!load_mount_points()) {
    fprintf(stderr, "ERROR: failed to load mount table\n");
    free(root_real);
    free_mount_list();
    return 2;
  }

  int flags = FTW_PHYS | FTW_ACTIONRETVAL;

  /*
    FTW_PHYS:
      Do not follow symlinks.

    FTW_ACTIONRETVAL:
      Allows returning FTW_SKIP_SUBTREE for nested mount points.
  */
  if (nftw(root_real, walk_callback, 32, flags) != 0) {
    perror("nftw");
    free(root_real);
    free_mount_list();
    return 2;
  }

  printf("\n");

  int exit_code;

  if (issue_count == 0) {
    printf("OK: no subtree escape mechanisms found.\n");
    exit_code = 0;
  } else {
    printf("NOT OK: found %lu issue(s).\n", issue_count);
    exit_code = 1;
  }

  free(root_real);
  free_mount_list();
  return exit_code;
}
