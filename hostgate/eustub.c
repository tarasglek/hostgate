/* Debian's libelf.a needs elfutils-internal libeu.a, which is not shipped; these two tsearch wrappers are all it wants. */
#define _GNU_SOURCE
#include <search.h>
typedef struct { void *root; } eu_search_tree;
void eu_search_tree_init(eu_search_tree *t) { t->root = 0; }
void eu_search_tree_fini(eu_search_tree *t, void (*f)(void *)) { tdestroy(t->root, f); t->root = 0; }
