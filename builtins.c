#include "builtins.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>

#include "executor.h"
#include "parser.h"

typedef BuiltinResult (*BuiltinFn)(char **tokens, bgjob *jobs, int *bgjobs_counter);

/* Built-in helpers (not exported): keep user-visible messages identical. */
static bool handle_bye(const bgjob *jobs, const int *bgjobs_counter)
{
    for (int i = 0; i < *bgjobs_counter; i++)
        kill(jobs[i].pid, SIGKILL);

    exit(EXIT_SUCCESS);
}

static bool handle_bgjobs(bgjob *jobs, const int *bgjobs_counter)
{
    printf("pid\tbgjob\n");
    for (int i = 0; i < *bgjobs_counter; i++)
        printf("%d\t%s\n", jobs[i].pid, jobs[i].command);

    return true;
}

static bool handle_kill(char **tokens, bgjob *jobs, int *bgjobs_counter)
{
    if (tokens[1] == NULL)
    {
        printf("kill requires a PID\n");
        return true;
    }

    char *endptr;
    const long target_pid_long = strtol(tokens[1], &endptr, 10);
    if (*endptr != '\0' || target_pid_long <= 0)
    {
        printf("Invalid PID '%s'\n", tokens[1]);
        return true;
    }
    const int target_pid = (int) target_pid_long;

    bool found = false;

    for (int i = 0; i < *bgjobs_counter; i++)
    {
        if (jobs[i].pid == target_pid)
        {
            kill(target_pid, SIGKILL);
            printf("Killed job with PID %d\n", target_pid);

            for (int j = i; j < *bgjobs_counter - 1; j++)
                jobs[j] = jobs[j + 1];

            (*bgjobs_counter)--;

            found = true;
            break;
        }
    }

    if (!found)
        printf("No such background job with PID %d\n", target_pid);

    return true;
}

static bool handle_cd(char **tokens)
{
    const char *target_path = tokens[1];

    if (target_path == NULL)
    {
        target_path = getenv("HOME");
        if (!target_path)
        {
            fprintf(stderr, "cd: HOME not set\n");
            return true;
        }
    }

    if (chdir(target_path) != 0)
        perror("cd");

    return true;
}

static bool handle_mysh(char **tokens, bgjob *jobs, int *bgjobs_counter)
{
    /* Execute commands from a file, line-by-line, in the current shell context. */
    if (tokens[1] == NULL)
    {
        printf("mysh**: missing filename\n");
        return true;
    }

    FILE *f = fopen(tokens[1], "r");
    if (!f)
    {
        perror("fopen");
        return true;
    }

    char *line = NULL;
    size_t n = 0;
    while (getline(&line, &n, f) != -1)
    {
        if (line[0] != '#' && strlen(line) > 0)
        {
            unsigned int token_count;
            char **inner_tokens = tokenizer(line, &token_count);

            if (inner_tokens[0] != NULL)
            {
                const BuiltinResult result = builtins_handle(inner_tokens, jobs, bgjobs_counter);
                if (result == BUILTIN_EXIT)
                    break;
                if (result == BUILTIN_NEEDS_PARENT || result == BUILTIN_HANDLED)
                    continue;

                executor_execute_tokens(inner_tokens, token_count, jobs, bgjobs_counter);
            }
        }
    }

    free(line);
    fclose(f);
    return true;
}

static BuiltinResult builtin_bye(char **tokens, bgjob *jobs, int *bgjobs_counter)
{
    (void)tokens;
    handle_bye(jobs, bgjobs_counter);
    return BUILTIN_EXIT; /* Unreachable: handle_bye() exits. */
}

static BuiltinResult builtin_cd(char **tokens, bgjob *jobs, int *bgjobs_counter)
{
    (void)jobs;
    (void)bgjobs_counter;
    handle_cd(tokens);
    return BUILTIN_NEEDS_PARENT;
}

static BuiltinResult builtin_bgjobs(char **tokens, bgjob *jobs, int *bgjobs_counter)
{
    (void)tokens;
    handle_bgjobs(jobs, bgjobs_counter);
    return BUILTIN_HANDLED;
}

static BuiltinResult builtin_kill(char **tokens, bgjob *jobs, int *bgjobs_counter)
{
    handle_kill(tokens, jobs, bgjobs_counter);
    return BUILTIN_HANDLED;
}

static BuiltinResult builtin_mysh(char **tokens, bgjob *jobs, int *bgjobs_counter)
{
    handle_mysh(tokens, jobs, bgjobs_counter);
    return BUILTIN_HANDLED;
}

typedef struct {
    const char *name;
    BuiltinFn fn;
} BuiltinDispatchEntry;

static const BuiltinDispatchEntry BUILTIN_DISPATCH[] = {
    { "exit",   builtin_bye },
    { "bye",    builtin_bye },
    { "cd",     builtin_cd },
    { "bgjobs", builtin_bgjobs },
    { "kill",   builtin_kill },
    { "mysh",   builtin_mysh },
    { NULL,     NULL }
};

BuiltinResult builtins_handle(char **tokens, bgjob *jobs, int *bgjobs_counter)
{
    /* Dispatch by exact command name match (no prefix matching). */
    if (!tokens || tokens[0] == NULL)
        return BUILTIN_NONE;

    for (const BuiltinDispatchEntry *entry = BUILTIN_DISPATCH; entry->name != NULL; entry++)
        if (strcmp(tokens[0], entry->name) == 0)
            return entry->fn(tokens, jobs, bgjobs_counter);

    return BUILTIN_NONE;
}
