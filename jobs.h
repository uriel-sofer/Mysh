#ifndef JOBS_H
#define JOBS_H

#include <sys/types.h>

#define MAX_JOBS 10
#define BUFFER_SIZE 1024

typedef struct bgjob {
    pid_t pid;
    char command[BUFFER_SIZE];
} bgjob;

void jobs_init(bgjob jobs[MAX_JOBS], int *bgjobs_counter);
void jobs_add_background(char **tokens, bgjob *jobs, int *bgjobs_counter, char **argv, pid_t pid);

#endif /* JOBS_H */
