# mysh – A Simple Unix Shell

A minimal Unix shell implemented in C.

## Features
- Built-in commands: `cd`, `exit`, `bye`, `bgjobs`, `kill`, `mysh`
- Background job support (e.g., `sleep 5 &`)
- I/O redirection with `<` and `>`
- Command piping with `|`
- Nested script execution (`mysh script.mysh`)

## Design notes
- Built-ins are dispatched through a single table (`BUILTIN_DISPATCH` in `builtins.c`) that maps command names (and aliases like `exit`/`bye`) to handler functions.
- Each handler returns a `BuiltinResult` so the caller can decide whether to continue the main loop, skip `exec`, or exit.

## Manual tests
- Foreground Ctrl+C: run `sleep 10`, press Ctrl+C, verify `mysh` stays open and returns to a prompt.
- Pipeline Ctrl+C: run `cat | cat`, press Ctrl+C, verify the pipeline stops and `mysh` stays open.
- Background sanity: run `sleep 10 &`, verify you still get a prompt and the shell remains usable.

## Usage
```bash
./mysh
mysh~~> echo Hello > file.txt
mysh~~> cat < file.txt | sort
Hello
