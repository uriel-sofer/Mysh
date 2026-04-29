#ifndef BUILTINS_H
#define BUILTINS_H

#include "jobs.h"

typedef enum {
    BUILTIN_NONE,
    BUILTIN_HANDLED,
    BUILTIN_EXIT,
    BUILTIN_NEEDS_PARENT
} BuiltinResult;

BuiltinResult builtins_handle(char **tokens, bgjob *jobs, int *bgjobs_counter);

#endif /* BUILTINS_H */
