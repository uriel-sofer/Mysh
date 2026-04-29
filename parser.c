#include "parser.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/errno.h>

/* Token classification helpers used by tokenizer/argv builder. */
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

char **tokenizer(char *line, unsigned int *token_count)
{
    /* Note: token strings are heap-allocated (strdup/malloc) and are intentionally
     * not freed in this program's current design (small, long-lived shell).
     */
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

            if (token[start] == '>' && token[start + 1] == '>')
            {
                /* Treat '>>' as its own token even when adjacent to text. */
                tokens[(*token_count)++] = strdup(">>");
                start += 2;
                continue;
            }

            if (is_special_char(token[start]))
            {
                char *sym = malloc(2);
                sym[0] = token[start];
                sym[1] = '\0';
                tokens[(*token_count)++] = sym;
                start++;
                continue;
            }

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

bool parser_is_background_command(char **tokens, unsigned int *token_count)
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

PipedSegments parser_pipes_segmentation(char **tokens, const unsigned int token_count)
{
    if (!tokens)
        return (PipedSegments) { .segments = NULL, .count = 0 };

    /* Count pipes first to size the segments array. */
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
            /* Replace '|' with NULL to terminate the previous argv segment. */
            tokens[i] = NULL;
            if (i + 1 < token_count)
                segments[seg_idx++] = &tokens[i + 1];
        }
    }

    return (PipedSegments) { .segments = segments, .count = segments_count };
}

void parser_extract_input_output_redirection(
    char **tokens,
    const unsigned int token_count,
    const char **infile,
    const char **outfile,
    bool *append
)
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
                i++;
            }
            else if (strcmp(tokens[i], ">") == 0 || strcmp(tokens[i], ">>") == 0)
            {
                *append = (strcmp(tokens[i], ">>") == 0);
                *outfile = tokens[i + 1];
                tokens[i] = NULL;
                tokens[i + 1] = NULL;
                i++;
            }
        }
    }
}

char **parser_argv_construction(char *const *tokens, const unsigned int token_count)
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
                for (unsigned int j = 0; j < arg_index; j++)
                    free(argv[j]);
                free(argv);
                return NULL;
            }
            strcpy(argv[arg_index], tokens[i]);
            arg_index++;
        }
    }
    argv[arg_index] = NULL;
    return argv;
}
