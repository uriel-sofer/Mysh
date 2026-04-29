#ifndef PARSER_H
#define PARSER_H

#include <stdbool.h>

/* Parsing utilities:
 * - Tokenization splits words and special operators (<, >, >>, |, &)
 * - Pipe segmentation rewrites '|' tokens into NULL terminators and returns an
 *   array of segment pointers.
 * - Redirection extraction nulls out redirection tokens and returns filenames.
 */
typedef struct {
    char ***segments;       /* Array of segments (each a NULL-terminated argv) */
    unsigned int count;     /* Number of segments */
} PipedSegments;

char **tokenizer(char *line, unsigned int *token_count);
bool parser_is_background_command(char **tokens, unsigned int *token_count);

PipedSegments parser_pipes_segmentation(char **tokens, unsigned int token_count);

void parser_extract_input_output_redirection(
    char **tokens,
    unsigned int token_count,
    const char **infile,
    const char **outfile,
    bool *append
);

char **parser_argv_construction(char *const *tokens, unsigned int token_count);

#endif /* PARSER_H */
