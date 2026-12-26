#include "mdg_cli.h"

#include <stdio.h>

int main(int argc, char **argv)
{
    return mdg_cli_main(argc, argv, stdin);
}
