#include "executor.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/errno.h>

#include "builtins.h"
#include "parser.h"
#include "signals.h"

void free_string_array(char **arr)
{
    if (!arr) return;
    for (char **p = arr; *p != NULL; ++p)
        free(*p);
    free(arr);
}

static void redirect_standard_streams(const char *infile, const char *outfile, const bool append)
{
    /* Redirections are applied inside the child process before exec(). */
    if (infile)
    {
        if (freopen(infile, "r", stdin) == NULL)
        {
            perror("freopen infile");
            fprintf(stderr, "failed to open file '%s'\n", infile);
            _exit(errno);
        }
    }
    if (outfile)
    {
        if (append)
        {
            if (freopen(outfile, "a", stdout) == NULL)
            {
                perror("freopen outfile");
                _exit(errno);
            }
        }
        else
        {
            if (freopen(outfile, "w", stdout) == NULL)
            {
                perror("freopen outfile");
                _exit(errno);
            }
        }
    }
}

static void wait_for_process_completion(const char *cmd, const pid_t exec_line)
{
    int status;
    while (waitpid(exec_line, &status, 0) == -1)
    {
        if (errno == EINTR)
            continue;
        perror("waitpid");
        return;
    }
    if (WIFEXITED(status))
    {
        const int exit_code = WEXITSTATUS(status);
        if (exit_code != 0)
            fprintf(stdout, "command not found: %s\nexited with status %d\n", cmd, exit_code);
    }
    fflush(stderr);
}

static void configure_process_io(const PipedSegments segments, int pipe_fds[], const unsigned int i)
{
    if (i > 0)
        dup2(pipe_fds[(i - 1) * 2], STDIN_FILENO);

    if (i < segments.count - 1)
        dup2(pipe_fds[i * 2 + 1], STDOUT_FILENO);

    for (unsigned int j = 0; j < 2 * (segments.count - 1); j++)
        close(pipe_fds[j]);
}

static void execute_piped_commands(bgjob *jobs, int *bgjobs_counter, const PipedSegments segments)
{
    /* Pipeline execution: fork one child per segment and connect with pipes. */
    int pipe_fds[2 * segments.count - 1];
    for (unsigned int i = 0; i < segments.count - 1; i++)
    {
        if (pipe(pipe_fds + i * 2) == -1)
        {
            perror("pipe");
            _exit(errno);
        }
    }

    for (unsigned int i = 0; i < segments.count; i++)
    {
        const pid_t child_pid = fork();
        if (child_pid == -1)
        {
            perror("fork");
            _exit(errno);
        }

        if (child_pid == 0)
        {
            /* Child: restore default Ctrl+C behavior so foreground programs can be interrupted. */
            signals_reset_child_handlers();

            unsigned int arg_count = 0;
            while (segments.segments[i][arg_count] != NULL)
                arg_count++;

            const char *infile = NULL;
            const char *outfile = NULL;
            bool append = false;
            parser_extract_input_output_redirection(segments.segments[i], arg_count, &infile, &outfile, &append);

            configure_process_io(segments, pipe_fds, i);
            redirect_standard_streams(infile, outfile, append);

            char **argv = parser_argv_construction(segments.segments[i], arg_count);
            if (!argv) _exit(EXIT_FAILURE);

            const BuiltinResult result = builtins_handle(segments.segments[i], jobs, bgjobs_counter);
            if (result == BUILTIN_NEEDS_PARENT || result == BUILTIN_EXIT)
            {
                free_string_array(argv);
                _exit(EXIT_SUCCESS);
            }

            execvp(argv[0], argv);
            fprintf(stderr, "Failed to exec: %s\n", argv[0]);
            perror("execvp");

            fflush(stderr);
            fflush(stdout);

            free_string_array(argv);
            _exit(errno);
        }
    }

    for (unsigned int i = 0; i < 2 * (segments.count - 1); i++)
        close(pipe_fds[i]);

    for (unsigned int i = 0; i < segments.count; i++)
        while (wait(NULL) == -1 && errno == EINTR) {}

    free(segments.segments);
}

void executor_execute_tokens(char **tokens, unsigned int token_count, bgjob *jobs, int *bgjobs_counter)
{
    /* Entry point used by main loop and by the `mysh` builtin to execute a line. */
    const PipedSegments segments = parser_pipes_segmentation(tokens, token_count);

    if (segments.count > 1)
    {
        execute_piped_commands(jobs, bgjobs_counter, segments);
        return;
    }
    free(segments.segments);

    if (!tokens || tokens[0] == NULL)
        return;

    const char *infile;
    const char *outfile;
    bool append = false;
    parser_extract_input_output_redirection(tokens, token_count, &infile, &outfile, &append);

    const bool is_background = parser_is_background_command(tokens, &token_count);

    char **argv = parser_argv_construction(tokens, token_count);
    if (!argv) return;

    const pid_t child_pid = fork();
    if (child_pid == -1)
    {
        perror("fork");
        free_string_array(argv);
        return;
    }

    if (child_pid == 0)
    {
        signals_reset_child_handlers();
        redirect_standard_streams(infile, outfile, append);

        const BuiltinResult result = builtins_handle(tokens, jobs, bgjobs_counter);
        if (result == BUILTIN_EXIT || result == BUILTIN_NEEDS_PARENT || result == BUILTIN_HANDLED)
        {
            free_string_array(argv);
            _exit(EXIT_SUCCESS);
        }

        execvp(argv[0], argv);
        perror("execvp");
        fprintf(stderr, "Failed to exec: %s\n", argv[0]);

        fflush(stderr);
        fflush(stdout);

        free_string_array(argv);
        _exit(errno);
    }

    if (is_background)
        jobs_add_background(tokens, jobs, bgjobs_counter, argv, child_pid);
    else
        wait_for_process_completion(argv[0], child_pid);

    free_string_array(argv);
}
