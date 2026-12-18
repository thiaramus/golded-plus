//  This may look like C code, but it is really -*- C++ -*-

//  ------------------------------------------------------------------
//  The Goldware Library
//  Copyright (C) 1990-1999 Odinn Sorensen
//  ------------------------------------------------------------------
//  This library is free software; you can redistribute it and/or
//  modify it under the terms of the GNU Library General Public
//  License as published by the Free Software Foundation; either
//  version 2 of the License, or (at your option) any later version.
//
//  This library is distributed in the hope that it will be useful,
//  but WITHOUT ANY WARRANTY; without even the implied warranty of
//  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
//  Library General Public License for more details.
//
//  You should have received a copy of the GNU Library General Public
//  License along with this program; if not, write to the Free
//  Software Foundation, Inc., 59 Temple Place, Suite 330, Boston,
//  MA 02111-1307, USA
//  ------------------------------------------------------------------
//  $Id$
//  ------------------------------------------------------------------
//  SQLite3 (.sq3) msgbase implementation, initialization & lifecycle.
//  ------------------------------------------------------------------

#if defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

#include <sys/stat.h>
#include <gdbgerr.h>
#include <gmemdbg.h>
#include <gdbgtrk.h>
#include <gstrall.h>
#include <gcrcall.h>

#include <gmosq3.h>


//  ------------------------------------------------------------------

Sq3Wide* sq3wide = NULL;


//  ------------------------------------------------------------------

static const char* sq3_conn_pragmas =
    "PRAGMA busy_timeout = 5000;"
#ifdef __DOS__
    "PRAGMA journal_mode = TRUNCATE;"
#else
    "PRAGMA journal_mode = WAL;"
#endif
    "PRAGMA synchronous = NORMAL;"
    "PRAGMA journal_size_limit = 16777216;"
    "PRAGMA foreign_keys = ON;";

static const char* sq3_ddl_sql =
    "PRAGMA application_id = 0x4A535133;"
    "PRAGMA user_version = 1;"
    "PRAGMA page_size = 4096;"
    "CREATE TABLE IF NOT EXISTS area_meta ("
    "  id INTEGER PRIMARY KEY CHECK (id = 1),"
    "  date_created INTEGER NOT NULL,"
    "  mod_counter INTEGER NOT NULL DEFAULT 1,"
    "  active_msgs INTEGER NOT NULL DEFAULT 0,"
    "  password_crc INTEGER NOT NULL DEFAULT 4294967295,"
    "  base_msg_num INTEGER NOT NULL DEFAULT 1,"
    "  highwater_mark INTEGER NOT NULL DEFAULT 0,"
    "  max_msg_num INTEGER NOT NULL DEFAULT 0"
    ") STRICT;"
    "CREATE TABLE IF NOT EXISTS messages ("
    "  msg_num INTEGER PRIMARY KEY,"
    "  is_deleted INTEGER NOT NULL DEFAULT 0 CHECK (is_deleted IN (0, 1)),"
    "  user_crc INTEGER NOT NULL DEFAULT 4294967295,"
    "  revision INTEGER NOT NULL DEFAULT 1,"
    "  reserved_word INTEGER NOT NULL DEFAULT 0,"
    "  times_read INTEGER NOT NULL DEFAULT 0,"
    "  msgid_crc INTEGER NOT NULL DEFAULT 4294967295,"
    "  reply_crc INTEGER NOT NULL DEFAULT 4294967295,"
    "  reply_to INTEGER NOT NULL DEFAULT 0,"
    "  reply_1st INTEGER NOT NULL DEFAULT 0,"
    "  reply_next INTEGER NOT NULL DEFAULT 0,"
    "  date_written INTEGER NOT NULL DEFAULT 0,"
    "  date_received INTEGER NOT NULL DEFAULT 0,"
    "  date_processed INTEGER NOT NULL DEFAULT 0,"
    "  attribute INTEGER NOT NULL DEFAULT 0,"
    "  attribute2 INTEGER NOT NULL DEFAULT 0,"
    "  password_crc INTEGER NOT NULL DEFAULT 4294967295,"
    "  cost INTEGER NOT NULL DEFAULT 0,"
    "  sender_name BLOB,"
    "  receiver_name BLOB,"
    "  subject BLOB,"
    "  orig_addr BLOB,"
    "  dest_addr BLOB,"
    "  body BLOB NOT NULL"
    ") STRICT;"
    "CREATE TABLE IF NOT EXISTS message_subfields ("
    "  msg_num INTEGER NOT NULL REFERENCES messages(msg_num) ON DELETE CASCADE,"
    "  seq INTEGER NOT NULL,"
    "  lo_id INTEGER NOT NULL,"
    "  hi_id INTEGER NOT NULL DEFAULT 0,"
    "  data BLOB NOT NULL,"
    "  PRIMARY KEY (msg_num, seq)"
    ") WITHOUT ROWID, STRICT;"
    "CREATE TABLE IF NOT EXISTS lastreads ("
    "  user_crc INTEGER PRIMARY KEY,"
    "  user_id INTEGER NOT NULL,"
    "  last_read_msg INTEGER NOT NULL DEFAULT 0,"
    "  high_read_msg INTEGER NOT NULL DEFAULT 0"
    ") WITHOUT ROWID, STRICT;"
    "CREATE INDEX IF NOT EXISTS idx_messages_active"
    "  ON messages (msg_num, user_crc, times_read, attribute)"
    "  WHERE is_deleted = 0;"
    "CREATE INDEX IF NOT EXISTS idx_messages_msgid_crc"
    "  ON messages (msgid_crc)"
    "  WHERE is_deleted = 0;"
    "CREATE INDEX IF NOT EXISTS idx_messages_reply_crc"
    "  ON messages (reply_crc)"
    "  WHERE is_deleted = 0;";


//  ------------------------------------------------------------------

char* sq3_strlwr(char* str)
{
    char* p = str;
    while(*p)
    {
        if((*p >= 'A') && (*p <= 'Z'))
            *p = (char)(*p - 'A' + 'a');
        ++p;
    }
    return str;
}


//  ------------------------------------------------------------------

uint32_t sq3_crc32(const char* str)
{
    if(!str || !*str)
        return 0xFFFFFFFFUL;

    char buf[1024];
    strxcpy(buf, str, sizeof(buf));
    sq3_strlwr(buf);
    return (uint32_t)strCrc32(buf, NO, CRC32_MASK_CCITT);
}


//  ------------------------------------------------------------------

uint32_t sq3_now_ts()
{
    time32_t a = gtime(NULL);
    struct tm tp;
    ggmtime(&tp, &a);
    tp.tm_isdst = -1;
    time32_t b = gmktime(&tp);
    return (uint32_t)(a + a - b);
}


//  ------------------------------------------------------------------

Sq3Wide* sq3_ensure_wide()
{
    if(sq3wide == NULL)
    {
        sq3wide = (Sq3Wide*)throw_calloc(1, sizeof(Sq3Wide));
        sq3wide->lookreplies = true;
        sq3wide->harddelete = false;
    }

    const char* uname = "";
    if(WideUsername && (WideUsernames > 0) && WideUsername[0])
        uname = WideUsername[0];

    sq3wide->userid = sq3wide->usercrc = sq3_crc32(uname);
    return sq3wide;
}


//  ------------------------------------------------------------------

void Sq3Init(int harddelete)
{
    GFTRK("Sq3Init");

    Sq3Wide* w = sq3_ensure_wide();
    w->harddelete = harddelete;

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Exit()
{
    throw_xrelease(sq3wide);
}


//  ------------------------------------------------------------------

Sq3Area::~Sq3Area()
{
    if(data != NULL)
    {
        raw_close();
        data_close();
    }
}


//  ------------------------------------------------------------------

void Sq3Area::data_open()
{
    wide = sq3_ensure_wide();
    if(data == NULL)
        data = (Sq3Data*)throw_calloc(1, sizeof(Sq3Data));
    else
        memset(data, 0, sizeof(Sq3Data));
}


//  ------------------------------------------------------------------

void Sq3Area::data_close()
{
    if(data != NULL)
    {
        throw_xrelease(data);
    }
}


//  ------------------------------------------------------------------

bool Sq3Area::build_db_path(char* out, size_t outsz) const
{
    if(!out || (outsz == 0))
        return false;

    const char* rp = real_path();
    if(!rp || !*rp)
        return false;

    size_t len = strlen(rp);
    if((len >= 4) && strieql(rp + len - 4, ".sq3"))
    {
        if(len >= outsz)
            return false;
        memcpy(out, rp, len + 1);
        return true;
    }

    int n = snprintf(out, outsz, "%s.sq3", rp);
    return (n > 0) && ((size_t)n < outsz);
}


//  ------------------------------------------------------------------

bool Sq3Area::exec_sql(sqlite3* db, const char* sql)
{
    if(!db || !sql)
        return false;

    char* errmsg = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
    if(errmsg)
        sqlite3_free(errmsg);
    return (rc == SQLITE_OK);
}


//  ------------------------------------------------------------------

bool Sq3Area::begin_txn()
{
    return (data && data->db) ? exec_sql(data->db, "BEGIN IMMEDIATE;") : false;
}


//  ------------------------------------------------------------------

bool Sq3Area::commit_txn()
{
    if(!data || !data->db)
        return false;
    if(!exec_sql(data->db, "COMMIT;"))
    {
        rollback_txn();
        return false;
    }
    return true;
}


//  ------------------------------------------------------------------

void Sq3Area::rollback_txn()
{
    if(data && data->db)
        exec_sql(data->db, "ROLLBACK;");
}


//  ------------------------------------------------------------------

bool Sq3Area::prepare_stmt(sqlite3_stmt*& stmt, const char* sql)
{
    if(!data || !data->db)
        return false;

    if(stmt != NULL)
    {
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
        return true;
    }

    return (sqlite3_prepare_v2(data->db, sql, -1, &stmt, NULL) == SQLITE_OK);
}


//  ------------------------------------------------------------------

void Sq3Area::finalize_stmts()
{
    if(!data)
        return;

    sqlite3_stmt** stmts[] = {
        &data->stmt_get_meta,
        &data->stmt_list_active,
        &data->stmt_get_hdr,
        &data->stmt_get_msg,
        &data->stmt_get_subf,
        &data->stmt_get_replynext,
        &data->stmt_ins_msg,
        &data->stmt_upd_msg,
        &data->stmt_upd_hdr,
        &data->stmt_ins_subf,
        &data->stmt_del_subf,
        &data->stmt_soft_del,
        &data->stmt_hard_del,
        &data->stmt_upd_timesread,
        &data->stmt_get_lread,
        &data->stmt_put_lread
    };

    for(size_t i = 0; i < ARRAYSIZE(stmts); i++)
    {
        if(*stmts[i] != NULL)
        {
            sqlite3_finalize(*stmts[i]);
            *stmts[i] = NULL;
        }
    }
}


//  ------------------------------------------------------------------

static bool sq3_read_pragma_u32(sqlite3* db, const char* sql, uint32_t& out)
{
    sqlite3_stmt* stmt = NULL;
    if(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return false;

    int rc = sqlite3_step(stmt);
    if(rc == SQLITE_ROW)
    {
        out = (uint32_t)sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
        return true;
    }

    sqlite3_finalize(stmt);
    return false;
}


//  ------------------------------------------------------------------

static bool sq3_table_exists(sqlite3* db, const char* table_name, bool& exists_out)
{
    sqlite3_stmt* stmt = NULL;
    if(sqlite3_prepare_v2(db,
                          "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?;",
                          -1, &stmt, NULL) != SQLITE_OK)
    {
        return false;
    }

    sqlite3_bind_text(stmt, 1, table_name, -1, SQLITE_STATIC);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if(rc == SQLITE_ROW)
    {
        exists_out = true;
        return true;
    }
    if(rc == SQLITE_DONE)
    {
        exists_out = false;
        return true;
    }
    return false;
}


//  ------------------------------------------------------------------

bool Sq3Area::raw_open(bool create_if_missing)
{
    GFTRK("Sq3Area::raw_open");

    if(!data)
    {
        GFTRK(0);
        return false;
    }

    if(data->db != NULL)
    {
        GFTRK(0);
        return true;
    }

    Path dbpath;
    if(!build_db_path(dbpath, sizeof(dbpath)))
    {
        if(WideLog)
            WideLog->printf("! Invalid SQLite3 msgbase path for %s.", echoid());
        GFTRK(0);
        return false;
    }

    struct stat st;
    bool exists = (stat(dbpath, &st) == 0);
    if(exists && S_ISDIR(st.st_mode))
    {
        if(WideLog)
            WideLog->printf("! SQLite3 msgbase path is a directory: %s.", dbpath);
        GFTRK(0);
        return false;
    }

    if(!exists && !create_if_missing)
    {
        GFTRK(0);
        return false;
    }

    int flags = SQLITE_OPEN_READWRITE | (create_if_missing ? SQLITE_OPEN_CREATE : 0);
    int open_rc = sqlite3_open_v2(dbpath, &data->db, flags, NULL);
    if((open_rc != SQLITE_OK) && !create_if_missing)
    {
        raw_close();
        open_rc = sqlite3_open_v2(dbpath, &data->db, SQLITE_OPEN_READONLY, NULL);
    }
    if(open_rc != SQLITE_OK)
    {
        if(WideLog)
        {
            WideLog->printf("! A SQLite3 msgbase file could not be opened: %s (%s).",
                            dbpath, data->db ? sqlite3_errmsg(data->db) : "out of memory");
        }
        raw_close();
        GFTRK(0);
        return false;
    }

    bool need_init = !exists;

    if(exists)
    {
        // Validate existing DB BEFORE running WAL/mutating pragmas
        exec_sql(data->db, "PRAGMA busy_timeout = 5000;");

        uint32_t page_count = 0;
        uint32_t app_id = 0;
        uint32_t user_ver = 0;
        bool has_meta = false;

        if(!sq3_read_pragma_u32(data->db, "PRAGMA page_count;", page_count) ||
           !sq3_read_pragma_u32(data->db, "PRAGMA application_id;", app_id) ||
           !sq3_read_pragma_u32(data->db, "PRAGMA user_version;", user_ver) ||
           !sq3_table_exists(data->db, "area_meta", has_meta))
        {
            if(WideLog)
                WideLog->printf("! Invalid or corrupt SQLite3 msgbase file: %s.", dbpath);
            raw_close();
            GFTRK(0);
            return false;
        }

        if((page_count == 0) && !has_meta && (app_id == 0) && (user_ver == 0))
        {
            if(!create_if_missing)
            {
                raw_close();
                GFTRK(0);
                return false;
            }
            need_init = true;
        }
        else if(!has_meta || (app_id != SQ3_APP_ID) || (user_ver != SQ3_USER_VERSION))
        {
            if(WideLog)
            {
                WideLog->printf("! Rejected invalid/unknown-version .sq3 file %s (app_id=0x%08X, user_version=%u).",
                                dbpath, (unsigned)app_id, (unsigned)user_ver);
            }
            raw_close();
            GFTRK(0);
            return false;
        }
    }

    if(need_init)
    {
        exec_sql(data->db,
                 "PRAGMA page_size = 4096;"
                 "PRAGMA application_id = 0x4A535133;"
                 "PRAGMA user_version = 1;");
    }

    if(!sqlite3_db_readonly(data->db, "main"))
    {
        if(!exec_sql(data->db, sq3_conn_pragmas))
        {
            if(WideLog)
                WideLog->printf("! Failed to apply SQLite3 pragmas on %s (%s).", dbpath, sqlite3_errmsg(data->db));
            raw_close();
            GFTRK(0);
            return false;
        }
    }
    else
    {
        exec_sql(data->db, "PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;");
    }

    if(need_init)
    {
        if(!begin_txn())
        {
            raw_close();
            GFTRK(0);
            return false;
        }

        bool has_meta = false;
        if(!sq3_table_exists(data->db, "area_meta", has_meta))
        {
            rollback_txn();
            raw_close();
            GFTRK(0);
            return false;
        }

        if(!has_meta)
        {
            if(!exec_sql(data->db, sq3_ddl_sql))
            {
                if(WideLog)
                    WideLog->printf("! Failed to initialize .sq3 schema on %s (%s).", dbpath, sqlite3_errmsg(data->db));
                rollback_txn();
                raw_close();
                GFTRK(0);
                return false;
            }

            sqlite3_stmt* stmt = NULL;
            if(sqlite3_prepare_v2(data->db,
                                  "INSERT OR IGNORE INTO area_meta "
                                  "(id, date_created, mod_counter, active_msgs, password_crc, "
                                  " base_msg_num, highwater_mark, max_msg_num) "
                                  "VALUES (1, ?, 1, 0, 4294967295, 1, 0, 0);",
                                  -1, &stmt, NULL) != SQLITE_OK)
            {
                rollback_txn();
                raw_close();
                GFTRK(0);
                return false;
            }

            sqlite3_bind_int64(stmt, 1, (sqlite3_int64)sq3_now_ts());
            int rc = sqlite3_step(stmt);
            sqlite3_finalize(stmt);

            if(rc != SQLITE_DONE)
            {
                rollback_txn();
                raw_close();
                GFTRK(0);
                return false;
            }
        }

        if(!commit_txn())
        {
            raw_close();
            GFTRK(0);
            return false;
        }

        if(!has_meta)
            exec_sql(data->db, "PRAGMA wal_checkpoint(PASSIVE);");
    }

    GFTRK(0);
    return true;
}


//  ------------------------------------------------------------------

void Sq3Area::raw_close()
{
    GFTRK("Sq3Area::raw_close");

    if(data != NULL)
    {
        finalize_stmts();
        if(data->db != NULL)
        {
            sqlite3_close(data->db);
            data->db = NULL;
        }
    }

    GFTRK(0);
}


//  ------------------------------------------------------------------

bool Sq3Area::load_meta()
{
    static const char* sql =
        "SELECT date_created, mod_counter, active_msgs, password_crc, "
        "       base_msg_num, highwater_mark, max_msg_num "
        "FROM area_meta WHERE id = 1;";

    if(!prepare_stmt(data->stmt_get_meta, sql))
        return false;

    int rc = sqlite3_step(data->stmt_get_meta);
    if(rc != SQLITE_ROW)
    {
        sqlite3_reset(data->stmt_get_meta);
        return false;
    }

    data->meta.date_created   = (uint32_t)sqlite3_column_int64(data->stmt_get_meta, 0);
    data->meta.mod_counter    = (uint32_t)sqlite3_column_int64(data->stmt_get_meta, 1);
    data->meta.active_msgs    = (uint32_t)sqlite3_column_int64(data->stmt_get_meta, 2);
    data->meta.password_crc   = (uint32_t)sqlite3_column_int64(data->stmt_get_meta, 3);
    data->meta.base_msg_num   = (uint32_t)sqlite3_column_int64(data->stmt_get_meta, 4);
    data->meta.highwater_mark = (uint32_t)sqlite3_column_int64(data->stmt_get_meta, 5);
    data->meta.max_msg_num    = (uint32_t)sqlite3_column_int64(data->stmt_get_meta, 6);

    if(data->meta.base_msg_num == 0)
        data->meta.base_msg_num = 1;

    sqlite3_reset(data->stmt_get_meta);
    return true;
}


//  ------------------------------------------------------------------

bool Sq3Area::load_lastread()
{
    static const char* sql =
        "SELECT user_id, last_read_msg, high_read_msg "
        "FROM lastreads WHERE user_crc = ?;";

    data->lastrec.usercrc  = wide->usercrc;
    data->lastrec.userid   = wide->userid;
    data->lastrec.lastread = 0;
    data->lastrec.highread = 0;

    if(!prepare_stmt(data->stmt_get_lread, sql))
        return false;

    sqlite3_bind_int64(data->stmt_get_lread, 1, (sqlite3_int64)wide->usercrc);
    int rc = sqlite3_step(data->stmt_get_lread);

    if(rc == SQLITE_ROW)
    {
        data->lastrec.userid   = (uint32_t)sqlite3_column_int64(data->stmt_get_lread, 0);
        data->lastrec.lastread = (uint32_t)sqlite3_column_int64(data->stmt_get_lread, 1);
        data->lastrec.highread = (uint32_t)sqlite3_column_int64(data->stmt_get_lread, 2);
    }

    sqlite3_reset(data->stmt_get_lread);
    return (rc == SQLITE_ROW) || (rc == SQLITE_DONE);
}


//  ------------------------------------------------------------------

bool Sq3Area::open_area(bool create_if_missing)
{
    GFTRK("Sq3Area::open_area");

    if(!raw_open(create_if_missing))
    {
        GFTRK(0);
        return false;
    }

    if(!load_meta())
    {
        if(WideLog)
            WideLog->printf("! Failed to read area_meta for %s.", echoid());
        raw_close();
        GFTRK(0);
        return false;
    }

    load_lastread();
    data->timesposted = 0;

    GFTRK(0);
    return true;
}


//  ------------------------------------------------------------------

void Sq3Area::open()
{
    GFTRK("Sq3Area::open");

    isopen++;
    if(isopen > 2)
    {
        if(WideLog)
        {
            WideLog->ErrTest();
            WideLog->printf("! Trying to open a SQLite3 msgbase more than twice.");
            WideLog->printf(": %s, %s.", echoid(), path());
            WideLog->printf("+ Info: This indicates a serious bug.");
            WideLog->printf("+ Advice: Report to the Author immediately.");
        }
        TestErrorExit();
    }
    if(isopen == 1)
    {
        if(ispacked())
        {
            isopen--;
            const char* newpath = Unpack(path());
            if(newpath == NULL)
                packed(false);
            set_real_path(newpath ? newpath : path());
            isopen++;
        }
        data_open();
        if(open_area(true))
        {
            scan();
        }
        else
        {
            if(Msgn)
                Msgn->ResetAll();
            if(PMrk)
                PMrk->ResetAll();
            lastread = 0;
            lastreadentry = 0;
        }
    }

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::save_lastread()
{
    GFTRK("Sq3Area::save_lastread");

    if(!data || !data->db)
    {
        GFTRK(0);
        return;
    }

    static const char* sql =
        "INSERT INTO lastreads (user_crc, user_id, last_read_msg, high_read_msg) "
        "VALUES (?, ?, ?, ?) "
        "ON CONFLICT(user_crc) DO UPDATE SET "
        "  user_id = excluded.user_id, "
        "  last_read_msg = excluded.last_read_msg, "
        "  high_read_msg = excluded.high_read_msg;";

    data->lastrec.usercrc  = wide->usercrc;
    data->lastrec.userid   = wide->userid;
    data->lastrec.lastread = Msgn ? Msgn->CvtReln(lastread) : 0;
    if(data->lastrec.lastread > data->lastrec.highread)
        data->lastrec.highread = data->lastrec.lastread;

    if(!begin_txn())
    {
        GFTRK(0);
        return;
    }

    if(!prepare_stmt(data->stmt_put_lread, sql))
    {
        rollback_txn();
        GFTRK(0);
        return;
    }

    sqlite3_bind_int64(data->stmt_put_lread, 1, (sqlite3_int64)data->lastrec.usercrc);
    sqlite3_bind_int64(data->stmt_put_lread, 2, (sqlite3_int64)data->lastrec.userid);
    sqlite3_bind_int64(data->stmt_put_lread, 3, (sqlite3_int64)data->lastrec.lastread);
    sqlite3_bind_int64(data->stmt_put_lread, 4, (sqlite3_int64)data->lastrec.highread);

    int rc = sqlite3_step(data->stmt_put_lread);
    sqlite3_reset(data->stmt_put_lread);

    if((rc != SQLITE_DONE) ||
       !exec_sql(data->db, "UPDATE area_meta SET mod_counter = mod_counter + 1 WHERE id = 1;") ||
       !commit_txn())
    {
        rollback_txn();
        GFTRK(0);
        return;
    }

    data->timesposted = 0;

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::close()
{
    GFTRK("Sq3Area::close");

    if(isopen)
    {
        if(isopen == 1)
        {
            if(data && (data->db != NULL))
                save_lastread();
            if(data)
                data->islocked = false;
            raw_close();
            if(Msgn)
                Msgn->Reset();
            data_close();
            if(ispacked())
                CleanUnpacked(real_path());
        }
        isopen--;
    }
    else
    {
        if(WideLog)
        {
            WideLog->ErrTest();
            WideLog->printf("! Trying to close an already closed SQLite3 msgbase.");
            WideLog->printf(": %s, %s.", echoid(), path());
            WideLog->printf("+ Info: This indicates a potentially serious bug.");
            WideLog->printf("+ Advice: Report to the Author immediately.");
        }
        TestErrorExit();
    }

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::suspend()
{
    GFTRK("Sq3Area::suspend");

    if(data && (data->db != NULL))
    {
        save_lastread();
        raw_close();
    }

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::resume()
{
    GFTRK("Sq3Area::resume");

    if(data && raw_open(true))
    {
        if(load_meta() && (data->meta.mod_counter != data->cached_mod_counter))
            scan();
    }

    GFTRK(0);
}


//  ------------------------------------------------------------------

bool Sq3Area::update_highwater_mark(bool reset)
{
    bool was_open = (isopen > 0) && (data != NULL) && (data->db != NULL);

    if(!was_open)
    {
        if(ispacked())
        {
            const char* newpath = Unpack(path());
            if(newpath == NULL)
                packed(false);
            set_real_path(newpath ? newpath : path());
        }
        data_open();
        if(!open_area(false))
        {
            data_close();
            if(ispacked())
                CleanUnpacked(real_path());
            return false;
        }
    }

    bool ok = false;
    if(begin_txn())
    {
        if(reset)
        {
            ok = exec_sql(data->db,
                          "UPDATE area_meta "
                          "SET highwater_mark = 0, mod_counter = mod_counter + 1 "
                          "WHERE id = 1;");
        }
        else
        {
            ok = exec_sql(data->db,
                          "UPDATE area_meta "
                          "SET highwater_mark = COALESCE((SELECT MAX(msg_num) FROM messages WHERE is_deleted = 0), max_msg_num), "
                          "    mod_counter = mod_counter + 1 "
                          "WHERE id = 1;");
        }

        if(ok)
            ok = commit_txn();
        else
            rollback_txn();
    }

    if(ok)
    {
        load_meta();
        data->cached_mod_counter = data->meta.mod_counter;
    }

    if(!was_open)
    {
        raw_close();
        data_close();
        if(ispacked())
            CleanUnpacked(real_path());
    }

    return ok;
}


//  ------------------------------------------------------------------

void Sq3Area::set_highwater_mark()
{
    GFTRK("Sq3Area::set_highwater_mark");
    update_highwater_mark(false);
    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::reset_highwater_mark()
{
    GFTRK("Sq3Area::reset_highwater_mark");
    update_highwater_mark(true);
    GFTRK(0);
}


//  ------------------------------------------------------------------

#else
struct sq3_disabled_tu_1;
#endif // defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

//  ------------------------------------------------------------------
