#include "jobs.h"

#include <stdio.h>
#include <string.h>

void jobs_init(bgjob jobs[MAX_JOBS], int *bgjobs_counter)
{
    (void)jobs;
    if (bgjobs_counter)
        *bgjobs_counter = 0;
}

void jobs_add_background(char **tokens, bgjob *jobs, int *bgjobs_counter, char **argv, const pid_t pid)
{
    if (*bgjobs_counter >= MAX_JOBS)
    {
        for (int i = 0; i < MAX_JOBS - 1; i++)
            jobs[i] = jobs[i + 1];
        (*bgjobs_counter)--;
    }

    jobs[*bgjobs_counter].pid = pid;
    const char *cmd = (argv && argv[0] != NULL) ? argv[0] : "(null)";
    strncpy(jobs[*bgjobs_counter].command, cmd, BUFFER_SIZE - 1);
    jobs[*bgjobs_counter].command[BUFFER_SIZE - 1] = '\0';
    (*bgjobs_counter)++;

    printf("Started background job \"%s\" with PID %d\n", tokens[0], pid);
    fflush(stdout);
}
