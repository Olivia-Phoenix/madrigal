#ifndef MDG_CLI_H
#define MDG_CLI_H

#include <stdio.h>

/* Runs the madrigald command line. Returns the process exit code: 0 on
 * success, 1 for config/runtime/API errors, 2 for usage errors. Passwords are
 * read from in as one line per command. */
int mdg_cli_main(int argc, char **argv, FILE *in);

#endif
