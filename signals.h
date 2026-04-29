#ifndef SIGNALS_H
#define SIGNALS_H

/* Shell signal policy:
 * - Parent (shell) should not terminate on Ctrl+C.
 * - Foreground children should terminate on Ctrl+C (default SIGINT behavior).
 *
 * This project does not implement full job control.
 */

void signals_install_shell_handlers(void);
void signals_reset_child_handlers(void);

#endif /* SIGNALS_H */
