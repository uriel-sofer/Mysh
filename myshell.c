#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <pwd.h>
#include <sys/types.h>
#include <signal.h>
#include <sys/errno.h>

#define MAX_JOBS 10 // Tracked background jobs
#define BUFFER_SIZE 1024
#define PROMPT_SUFFIX "mysh~~> "

#define safe_free(p) do { if ((p) != NULL) { free(p); (p) = NULL; } } while (0)

/* SIGINT (Ctrl+C): keep the shell alive, but allow foreground children to terminate. */
static volatile sig_atomic_t got_sigint = 0;

static void sigint_handler(const int signum)
{
    (void)signum;
    got_sigint = 1;
    /* Async-signal-safe: helps keep the prompt on a fresh line. */
    (void)write(STDOUT_FILENO, "\n", 1);
}

static void install_shell_signal_handlers(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigint_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Don't SA_RESTART: let getline()/waitpid() return EINTR. */

    if (sigaction(SIGINT, &sa, NULL) != 0)
        perror("sigaction(SIGINT)");
}

static void reset_child_signal_handlers(void)
{
    /* In child processes, restore default Ctrl+C behavior. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGINT, &sa, NULL);
}

void free_string_array(char **arr)
{
    if (!arr) return;
    for (char **p = arr; *p != NULL; ++p)
        free(*p);
    free(arr);
}

typedef struct bgjob {
    pid_t pid;
    char command[BUFFER_SIZE];
} bgjob;

typedef struct {
    char ***segments;       // Array of segments (each a NULL-terminated argv)
    unsigned int count;     // Number of segments
} PipedSegments;

typedef struct stat stats;

typedef enum {
    BUILTIN_NONE,
    BUILTIN_HANDLED,
    BUILTIN_EXIT,
    BUILTIN_NEEDS_PARENT
} BuiltinResult;

/**
 * Built-in dispatch:
 * We keep built-ins in a single table mapping command names (including aliases)
 * to handler functions that return a BuiltinResult describing how the caller
 * should proceed.
 */
typedef BuiltinResult (*BuiltinFn)(char **tokens, bgjob *jobs, int *bgjobs_counter);


static bool is_special_char(const char c)
{
    return c == '&' || c == '<' || c == '>' || c == '|';
}

static bool is_special_token(const char *token)
{
    return token &&
           strlen(token) == 1 &&
           (is_special_char(token[0]) || strcmp(token, ">>") == 0);
}

/**
 * @brief Tokenizes a given input line into separate words.
 *
 * This function splits the input line into tokens separated by spaces, tabs, or newlines.
 * The returned array is statically allocated and should not be freed by the caller.
 *
 * @param line The input string to tokenize. It will be modified by this function.
 * @param token_count Pointer to store the number of tokens parsed.
 * @return A NULL-terminated array of pointers to the tokens.
 */
char **tokenizer(char *line, unsigned int *token_count);

/**
 * @brief Determines and executes built-in shell commands if matched.
 *
 * This function checks if the first token matches a built-in command (e.g., cd, exit, bgjobs).
 * If so, it executes the built-in and returns an enum indicating how the shell should proceed.
 *
 * This must be called both in the parent shell and in child processes to determine if exec should proceed.
 * Certain built-ins like `cd` and `exit` must only be executed in the parent context.
 *
 * @param tokens Tokenized input line.
 * @param jobs Background job array.
 * @param bgjobs_counter Pointer to background job count.
 * @return A BuiltinResult enum describing how the built-in was handled.
 */
BuiltinResult handle_builtin(char **tokens, bgjob *jobs, int *bgjobs_counter);

/**
 * @brief Executes a parsed command from tokens, handling background and foreground jobs.
 *
 * This function forks a new process to execute the given command tokens.
 * It checks if the command should run in the background (via '&') and updates
 * the background jobs list accordingly. If the command is a foreground job,
 * it waits for the child process to complete.
 *
 * @param tokens The array of command tokens (the first token is the command).
 * @param token_count The number of tokens parsed.
 * @param jobs The array to store background job information.
 * @param bgjobs_counter Pointer to the current count of background jobs.
 */
void execute_tokens(char **tokens, unsigned int token_count, bgjob *jobs, int *bgjobs_counter);

bool is_background_command(char **tokens, unsigned int *token_count);

/* BUILT-IN COMMANDS (helper functions) */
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

            // Drag the other jobs back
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

static bool handle_mysh(char **tokens, bgjob *jobs, int *bgjobs_counter)
{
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
        // Ignore # Comments and empty lines
        if (line[0] != '#' && strlen(line) > 0)
        {
            unsigned int token_count;
            char **inner_tokens = tokenizer(line, &token_count);

            if (inner_tokens[0] != NULL)
            {
                const BuiltinResult result = handle_builtin(inner_tokens, jobs, bgjobs_counter);
                if (result == BUILTIN_EXIT)
                    break;
                if (result == BUILTIN_NEEDS_PARENT || result == BUILTIN_HANDLED)
                    continue;

                execute_tokens(inner_tokens, token_count, jobs, bgjobs_counter);
            }
        }
    }

    free(line);
    fclose(f);
    return true;
}

static bool handle_cd(char** tokens)
{
    const char* target_path = tokens[1];

    if (target_path == NULL)
    {
        // No argument: go HOME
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

/* Built-in wrappers used by the dispatch table. */

static BuiltinResult builtin_bye(char **tokens, bgjob *jobs, int *bgjobs_counter)
{
    (void)tokens;
    handle_bye(jobs, bgjobs_counter);
    return BUILTIN_EXIT; // Unreachable: handle_bye() exits, kept for interface consistency.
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

/* Single source of truth for built-ins (order doesn't matter). */
static const BuiltinDispatchEntry BUILTIN_DISPATCH[] = {
    { "exit",   builtin_bye },
    { "bye",    builtin_bye },
    { "cd",     builtin_cd },
    { "bgjobs", builtin_bgjobs },
    { "kill",   builtin_kill },
    { "mysh",   builtin_mysh },
    { NULL,     NULL }
};

/**
 * @brief Builds the shell prompt string dynamically based on the user and current directory.
 *
 * The prompt format is: user@hostname current_dir mysh~~>
 * This function allocates memory for the prompt; the caller must free it.
 *
 * @param username The current user's name.
 * @param hostname The system's hostname.
 * @return A malloc allocated string containing the prompt, or NULL on failure.
 */
char *generate_prompt(const char *username, const char *hostname)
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

void initialize_user_and_hostname(char username[BUFFER_SIZE], char hostname[BUFFER_SIZE])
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
    int bgjobs_counter = 0;
    bgjob jobs[MAX_JOBS];
    char *line = NULL;

    char username[BUFFER_SIZE];
    char hostname[BUFFER_SIZE];
    initialize_user_and_hostname(username, hostname);

    setvbuf(stdout, NULL, _IOLBF, 0);
    install_shell_signal_handlers();

    while (true)
    {
        fflush(stdout);
        fflush(stderr);
        char *prompt = generate_prompt(username, hostname);

        if (prompt)
        {
            printf("%s", prompt);
            free(prompt);
        }
        // Read line
        size_t n = 0;
        if (getline(&line, &n, stdin) == -1)
        {
            if (errno == EINTR)
            {
                clearerr(stdin);
                safe_free(line);
                got_sigint = 0;
                continue;
            }
            break;
        }

        unsigned int token_count;
        char **tokens = prepare_tokens(line, &token_count);

        const BuiltinResult result = handle_builtin(tokens, jobs, &bgjobs_counter);
        if (result == BUILTIN_EXIT)
            break;
        if (result == BUILTIN_NEEDS_PARENT || result == BUILTIN_HANDLED)
            continue;

        execute_tokens(tokens, token_count, jobs, &bgjobs_counter);

        fflush(stdout);
        fflush(stderr);
        free(line);
        line = NULL;
    }
    free(line);
    return 0;
}

char **tokenizer(char *line, unsigned int *token_count)
{
    size_t capacity = 16;
    char **tokens = malloc(capacity * sizeof(char *));
    if (!tokens) return NULL;

    *token_count = 0;
    char *token = strtok(line, " \t\n");
    while (token != NULL)
    {
        size_t len = strlen(token);
        size_t start = 0;

        while (start < len)
        {
            if (*token_count + 1 >= capacity)
            {
                capacity *= 2;
                char **temp = realloc(tokens, capacity * sizeof(char *));
                if (!temp)
                {
                    for (unsigned int i = 0; i < *token_count; i++)
                        free(tokens[i]);
                    free(tokens);
                    return NULL;
                }
                tokens = temp;
            }

            // Handle >>
            if (token[start] == '>' && token[start + 1] == '>')
            {
                tokens[(*token_count)++] = strdup(">>");
                start += 2;
                continue;
            }

            // Handle a single special char
            if (is_special_char(token[start]))
            {
                char *sym = malloc(2);
                sym[0] = token[start];
                sym[1] = '\0';
                tokens[(*token_count)++] = sym;
                start++;
                continue;
            }

            // Handle normal word until the next special char
            size_t word_start = start;
            while (start < len && !is_special_char(token[start]))
                start++;

            if (start > word_start)
            {
                char backup = token[start];
                token[start] = '\0';
                tokens[(*token_count)++] = strdup(token + word_start);
                token[start] = backup;
            }
        }

        token = strtok(NULL, " \t\n");
    }

    tokens[(*token_count)] = NULL;
    return tokens;
}

BuiltinResult handle_builtin(char **tokens, bgjob *jobs, int *bgjobs_counter)
{
    if (!tokens || tokens[0] == NULL)
        return BUILTIN_NONE;

    for (const BuiltinDispatchEntry *entry = BUILTIN_DISPATCH; entry->name != NULL; entry++)
        if (strcmp(tokens[0], entry->name) == 0)
            return entry->fn(tokens, jobs, bgjobs_counter);

    return BUILTIN_NONE;
}

bool is_background_command(char **tokens, unsigned int *token_count)
{
    if (!tokens)
        return false;

    if (*token_count > 0 && tokens[*token_count - 1] && strcmp(tokens[*token_count - 1], "&") == 0)
    {
        tokens[*token_count - 1] = NULL;
        (*token_count)--;
        return true;
    }
    return false;
}

/**
 * @brief Splits a token array into segments separated by pipes.
 *
 * This function scans the token array for the '|' token. Each segment is a sequence of tokens between pipes,
 * where '|' tokens are replaced with NULL to terminate subarrays. The returned structure holds pointers to
 * each command segment and the count of segments.
 *
 * Note: The caller must free the returned segments array. The input `tokens` array is modified in-place.
 *
 * @param tokens The original token array (will be modified).
 * @param token_count The number of tokens in the input.
 * @return A PipedSegments struct containing token subarrays and count.
 */
static PipedSegments pipes_segmentation(char **tokens, const unsigned int token_count)
{
    if (!tokens)
        return (PipedSegments) { .segments = NULL, .count = 0 };

    unsigned int pipe_count = 0;
    for (unsigned int i = 0; i < token_count; i++)
        if (tokens[i] && strcmp(tokens[i], "|") == 0)
            pipe_count++;

    if (pipe_count == 0)
    {
        char ***single_segment = malloc(2 * sizeof(char **));
        if (!single_segment)
        {
            perror("malloc");
            _exit(errno);
        }
        single_segment[0] = tokens;
        single_segment[1] = NULL;
        // Defensive: if this function ever needs to free single_segment before return, do so here.
        // (Currently, no intermediate allocations to free here.)
        return (PipedSegments) { .segments = single_segment, .count = 1 };
    }

    const unsigned int segments_count = pipe_count + 1;
    char ***segments = calloc(segments_count, sizeof(char **));
    if (segments == NULL)
    {
        perror("calloc");
        _exit(errno);
    }

    unsigned int seg_idx = 0;
    segments[seg_idx++] = tokens;

    for (unsigned int i = 0; i < token_count; i++)
    {
        if (tokens[i] && strcmp(tokens[i], "|") == 0)
        {
            tokens[i] = NULL;
            if (i + 1 < token_count)
                segments[seg_idx++] = &tokens[i + 1];
        }
    }

    return (PipedSegments) { .segments = segments, .count = segments_count };
}

// Used when tokenizing
void extract_input_output_redirection(char **tokens, const unsigned int token_count, const char **infile, const char **outfile, bool* append)
{
    *infile = NULL;
    *outfile = NULL;
    for (unsigned int i = 0; i < token_count; i++)
    {
        if (tokens[i])
        {
            if ((strcmp(tokens[i], "<") == 0 || strcmp(tokens[i], ">") == 0 || strcmp(tokens[i], ">>") == 0))
            {
                if (i + 1 >= token_count || tokens[i + 1] == NULL)
                {
                    fprintf(stderr, "syntax error: missing filename for redirection '%s'\n", tokens[i]);
                    return;
                }
            }
        }
    }
    for (unsigned int i = 0; i + 1 < token_count; i++)
    {
        if (tokens[i] && tokens[i + 1])
        {
            if (strcmp(tokens[i], "<") == 0)
            {
                *infile = tokens[i + 1];
                tokens[i] = NULL;
                tokens[i + 1] = NULL;
                i++; // Skip the next token since it's already processed
            }
            else if (strcmp(tokens[i], ">") == 0 || strcmp(tokens[i], ">>") == 0)
            {
                *append = (strcmp(tokens[i], ">>") == 0);
                *outfile = tokens[i + 1];
                tokens[i] = NULL;
                tokens[i + 1] = NULL;
                i++; // Skip the next token since it's already processed
            }
        }
    }
}

// Used when executing children
void redirect_standard_streams(const char *infile, const char *outfile, const bool append)
{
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

/**
 * @brief Registers a new background job in the shell.
 *
 * If the background job list is full, it discards the oldest job.
 * This function stores the PID and command of the background job and prints its creation info.
 *
 * @param tokens The original tokens used to build the job description.
 * @param jobs The array of background jobs.
 * @param bgjobs_counter Pointer to the job count (will be incremented).
 * @param argv Cleaned argument array (argv[0] is used as the command name).
 * @param exec_line The PID of the newly forked background process.
 */
void handle_bg_job_execution(char **tokens, bgjob *jobs, int *bgjobs_counter, char **argv, const pid_t exec_line)
{
    if (*bgjobs_counter >= MAX_JOBS)
    {
        for (int i = 0; i < MAX_JOBS - 1; i++)
            jobs[i] = jobs[i + 1];
        (*bgjobs_counter)--;
    }

    jobs[*bgjobs_counter].pid = exec_line;
    const char *cmd = (argv[0] != NULL) ? argv[0] : "(null)";
    strncpy(jobs[*bgjobs_counter].command, cmd, BUFFER_SIZE - 1);
    jobs[*bgjobs_counter].command[BUFFER_SIZE - 1] = '\0';
    (*bgjobs_counter)++;

    printf("Started background job \"%s\" with PID %d\n", tokens[0], exec_line);
    fflush(stdout);
}

// After foreground child fork
void wait_for_process_completion(const char* cmd, const pid_t exec_line)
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

/**
 * Constructs a clean argv array for execvp command by nullifying irrelevant tokens like <, >, |, &
 * @param tokens tokens from the parsed line
 * @param token_count number of tokens
 * @return a clean argv array to send to exec command
 **/
static char** argv_construction(char *const *tokens, const unsigned int token_count)
{
    unsigned int argc = 0;
    for (unsigned int i = 0; i < token_count; i++)
        if (tokens[i] != NULL && !is_special_token(tokens[i]))
            argc++;

    char **argv = malloc((argc + 1) * sizeof(char *));
    if (!argv) return NULL;

    unsigned int arg_index = 0;
    for (unsigned int i = 0; i < token_count; i++)
    {
        if (tokens[i] != NULL && !is_special_token(tokens[i]))
        {
            argv[arg_index] = malloc(strlen(tokens[i]) + 1);
            if (!argv[arg_index])
            {
                free_string_array(argv);
                return NULL;
            }
            strcpy(argv[arg_index], tokens[i]);
            arg_index++;
        }
    }
    argv[arg_index] = NULL;
    return argv;
}

/**
 * @brief Configures stdin/stdout of a child process based on its position in a pipeline.
 *
 * If the process is not the first in the pipeline, stdin is redirected from the previous pipe.
 * If the process is not the last in the pipeline, stdout is redirected to the next pipe.
 * All pipe file descriptors are closed afterward to prevent leaks.
 *
 * @param segments Structure describing all piped command segments.
 * @param pipe_fds The full array of pipe file descriptors (read/write pairs).
 * @param i The index of the current command in the pipeline sequence.
 */
void configure_process_io(const PipedSegments segments, int pipe_fds[], const unsigned int i)
{
    // If not the first command, attach stdin to the previous
    if (i > 0)
        dup2(pipe_fds[(i - 1) * 2], STDIN_FILENO);

    // If not the last command, attach stdout to the next
    if (i < segments.count - 1)
        dup2(pipe_fds[i * 2 + 1], STDOUT_FILENO);

    // Close the other fds
    for (unsigned int j = 0; j < 2 * (segments.count - 1); j++)
        close(pipe_fds[j]);
}

void execute_piped_commands(bgjob *jobs, int *bgjobs_counter, const PipedSegments segments)
{
    int pipe_fds[2 * segments.count - 1];
    for (unsigned int i = 0; i < segments.count - 1; i++)
    {
        // Open pipes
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
            // Boy process
            reset_child_signal_handlers();
            unsigned int arg_count = 0;
            while (segments.segments[i][arg_count] != NULL)
                arg_count++;

            const char *infile = NULL;
            const char *outfile = NULL;
            bool append = false;
            extract_input_output_redirection(segments.segments[i], arg_count, &infile, &outfile, &append);

            configure_process_io(segments, pipe_fds, i);

            redirect_standard_streams(infile, outfile, append);

            char** argv = argv_construction(segments.segments[i], arg_count);
            if (!argv)  _exit(EXIT_FAILURE);

            const BuiltinResult result = handle_builtin(segments.segments[i], jobs, bgjobs_counter);
            if (result == BUILTIN_NEEDS_PARENT || result == BUILTIN_EXIT)
            {
                // Built-in must be handled by parent or terminate shell — skip in child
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

    for (unsigned int i = 0; i < 2*(segments.count - 1); i++)
        close(pipe_fds[i]);

    for (unsigned int i = 0; i < segments.count; i++)
    {
        while (wait(NULL) == -1 && errno == EINTR) {}
    }
    // Free segments.segments before returning
    free(segments.segments);
}

void execute_tokens(char **tokens, unsigned int token_count, bgjob *jobs, int *bgjobs_counter)
{
    const PipedSegments segments = pipes_segmentation(tokens, token_count);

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
    extract_input_output_redirection(tokens, token_count, &infile, &outfile, &append);

    const bool is_background = is_background_command(tokens, &token_count);

    char** argv = argv_construction(tokens, token_count);
    if (!argv)  return;

    const pid_t child_pid = fork();
    if (child_pid == -1)
    {
        perror("fork");
        // Free argv and its contents
        free_string_array(argv);
        return;
    }

    // Boy process:
    if (child_pid == 0)
    {
        reset_child_signal_handlers();
        redirect_standard_streams(infile, outfile, append);

        const BuiltinResult result = handle_builtin(tokens, jobs, bgjobs_counter);
        if (result == BUILTIN_EXIT || result == BUILTIN_NEEDS_PARENT || result == BUILTIN_HANDLED)
        {
            for (char **p = argv; *p != NULL; ++p)
                free(*p);
            free(argv);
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
        handle_bg_job_execution(tokens, jobs, bgjobs_counter, argv, child_pid);
    else
        wait_for_process_completion(argv[0], child_pid);

    // Free argv and its contents
    free_string_array(argv);
}
