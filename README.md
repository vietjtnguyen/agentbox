# agentbox

agentbox is a convenience shell script to maintain a separate instance of an LLM coding harness and run it in containers with a project folder "mounted" so that the coding harness has constrained access.

Conceptually running agentbox composes three things together:

- a container image which should supply the development environment for a project
- the workspace for the agent which is "mounted" in the container as a read/write volume
- a folder that acts as the home folder for the coding harness storing both the installation, authentication, and settings

This allows one to maintain one or more coding harness configurations/authentications and control their visibility of the file system. It also separates the coding harness install from the development image which allows you to update the development image without having to reinstall and reauthenticate a coding harness. This works mostly because the coding harnesses (like Claude Code and OpenAI Codex) tend to install into `$HOME/.local` and store their state in `$HOME` as well (like in `$HOME/.claude` and `$HOME/.codex`.
