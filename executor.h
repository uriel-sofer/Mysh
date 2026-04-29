#ifndef EXECUTOR_H
#define EXECUTOR_H

#include "jobs.h"

void free_string_array(char **arr);
void executor_execute_tokens(char **tokens, unsigned int token_count, bgjob *jobs, int *bgjobs_counter);

#endif /* EXECUTOR_H */
