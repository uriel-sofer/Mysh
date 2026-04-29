#include "signals.h"

#include <signal.h>
#include <string.h>
#include <unistd.h>

/* Parent handler: don't exit on Ctrl+C; let blocked syscalls return EINTR. */
static void sigint_handler(const int signum)
{
    (void)signum;
    /* Async-signal-safe: keep prompt on a fresh line. */
    (void)write(STDOUT_FILENO, "\n", 1);
}

void signals_install_shell_handlers(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigint_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Don't SA_RESTART: let getline()/waitpid() return EINTR. */
    (void)sigaction(SIGINT, &sa, NULL);
}

void signals_reset_child_handlers(void)
{
    /* Children should behave like normal Unix programs with respect to Ctrl+C. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGINT, &sa, NULL);
}
