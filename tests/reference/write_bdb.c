/* Fixture writer only. Link against Berkeley DB 5.3 to generate a
 * DB_BTREE "main" like src/db.cpp. No libdb dependency in Rust. */
#include <db.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void read_blob(DBT *b, uint32_t n) {
    memset(b, 0, sizeof(*b));
    if (!n || n > 1048576) exit(2);
    b->size = n;
    b->data = malloc(n);
    if (!b->data || fread(b->data, n, 1, stdin) != 1) exit(3);
}
int main(int argc, char **argv) {
    DB *db;
    if (argc != 2 || db_create(&db, NULL, 0) ||
        db->set_pagesize(db, 1024) ||
        db->open(db, NULL, argv[1], "main", DB_BTREE, DB_CREATE|DB_EXCL, 0600))
        return 1;
    uint32_t lengths[2];
    while (fread(lengths, sizeof(lengths), 1, stdin) == 1) {
        DBT k, v;
        read_blob(&k, lengths[0]);
        read_blob(&v, lengths[1]);
        if (db->put(db, NULL, &k, &v, DB_NOOVERWRITE)) return 4;
        free(k.data);
        free(v.data);
    }
    return db->close(db, 0);
}
