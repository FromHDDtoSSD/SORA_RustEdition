/* Berkeley DB 4.8 handles contain function pointers. Keep the ABI in C.
 * The index never holds wallet data or raw blocks. */
#include <db.h>
#include <string.h>

DB *sora_index_open(const char *path, int create) {
    DB *db = NULL;
    if (db_create(&db, NULL, 0) != 0)
        return NULL;
    if (db->set_cachesize(db, 0, 16 * 1024 * 1024, 1) != 0 ||
        db->open(db, NULL, path, "main", DB_BTREE,
                 create ? DB_CREATE | DB_EXCL : 0, 0600) != 0) {
        db->close(db, 0);
        return NULL;
    }
    return db;
}

static DBT item(const void *bytes, unsigned int size) {
    DBT result;
    memset(&result, 0, sizeof(result));
    result.data = (void *)bytes;
    result.size = size;
    return result;
}

int sora_index_get(DB *db, const void *key, unsigned int n, void *out) {
    DBT k = item(key, n), v = item(out, 0);
    v.flags = DB_DBT_USERMEM;
    v.ulen = 32;
    return db->get(db, NULL, &k, &v, 0) == 0 ? (int)v.size : -1;
}

int sora_index_put(DB *db, const void *key, unsigned int n,
                   const void *value, unsigned int len) {
    DBT k = item(key, n), v = item(value, len);
    return db->put(db, NULL, &k, &v, 0);
}

int sora_index_sync(DB *db) { return db->sync(db, 0); }
void sora_index_close(DB *db) { db->close(db, 0); }
