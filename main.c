#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <pwd.h>
#include <sys/errno.h>

#include "builtins.h"
#include "executor.h"
#include "jobs.h"
#include "parser.h"
#include "signals.h"

#define PROMPT_SUFFIX "mysh~~> "

/* Prompt format: "<user>@<host> <basename(cwd)> mysh~~> " */
static char *generate_prompt(const char *username, const char *hostname)
{
    char *cwd = getcwd(NULL, 0);
    if (!cwd) return NULL;

    const char *base = cwd;
    const char *slash = strrchr(cwd, '/');
    if (slash) base = slash + 1;

    char *prompt = malloc(BUFFER_SIZE);
    if (!prompt)
    {
        free(cwd);
        return NULL;
    }

    snprintf(prompt, BUFFER_SIZE, "%s@%s %s %s", username, hostname, base, PROMPT_SUFFIX);
    free(cwd);
    return prompt;
}

static void initialize_user_and_hostname(char username[BUFFER_SIZE], char hostname[BUFFER_SIZE])
{
    const struct passwd *pw = getpwuid(getuid());
    if (pw && pw->pw_name)
        strncpy(username, pw->pw_name, BUFFER_SIZE - 1);
    else
        strncpy(username, "user", BUFFER_SIZE - 1);
    username[BUFFER_SIZE - 1] = '\0';

    if (gethostname(hostname, BUFFER_SIZE) != 0)
        strncpy(hostname, "localhost", BUFFER_SIZE - 1);
    hostname[BUFFER_SIZE - 1] = '\0';
}

static char **prepare_tokens(const char *line, unsigned int *token_count)
{
    static char line_copy[BUFFER_SIZE];
    strncpy(line_copy, line, BUFFER_SIZE - 1);
    line_copy[BUFFER_SIZE - 1] = '\0';
    return tokenizer(line_copy, token_count);
}

int main(void)
{
    /* Background jobs are tracked only for display/kill; no full job control. */
    int bgjobs_counter = 0;
    bgjob jobs[MAX_JOBS];
    jobs_init(jobs, &bgjobs_counter);

    char *line = NULL;

    char username[BUFFER_SIZE];
    char hostname[BUFFER_SIZE];
    initialize_user_and_hostname(username, hostname);

    setvbuf(stdout, NULL, _IOLBF, 0);
    signals_install_shell_handlers();

    while (true)
    {
        /* Prompt → read → parse → builtin/exec. */
        fflush(stdout);
        fflush(stderr);
        char *prompt = generate_prompt(username, hostname);

        if (prompt)
        {
            printf("%s", prompt);
            free(prompt);
        }

        size_t n = 0;
        if (getline(&line, &n, stdin) == -1)
        {
            if (errno == EINTR)
            {
                clearerr(stdin);
                free(line);
                line = NULL;
                continue;
            }
            break;
        }

        unsigned int token_count;
        char **tokens = prepare_tokens(line, &token_count);

        const BuiltinResult result = builtins_handle(tokens, jobs, &bgjobs_counter);
        if (result == BUILTIN_EXIT)
            break;
        if (result == BUILTIN_NEEDS_PARENT || result == BUILTIN_HANDLED)
            continue;

        executor_execute_tokens(tokens, token_count, jobs, &bgjobs_counter);

        fflush(stdout);
        fflush(stderr);
        free(line);
        line = NULL;
    }

    free(line);
    return 0;
}
