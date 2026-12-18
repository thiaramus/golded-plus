//  This may look like C code, but it is really -*- C++ -*-

//  ------------------------------------------------------------------
//  The Goldware Library
//  Copyright (C) 1990-1999 Odinn Sorensen
//  Copyright (C) 1999-2000 Alexander S. Aganichev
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
//  SQLite3 (.sq3) msgbase definitions and structures.
//  ------------------------------------------------------------------

#ifndef __GM_SQ3_H
#define __GM_SQ3_H

#if defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

#include <sqlite3.h>
#if SQLITE_VERSION_NUMBER < 3037000
    #error "SQLite3 >= 3.37.0 is required for .sq3 (STRICT table) support"
#endif

#include <gmoarea.h>


//  ------------------------------------------------------------------
//  SQLite3 (.sq3) schema constants

#define SQ3_APP_ID        0x4A535133UL
#define SQ3_USER_VERSION  1U
#define SQ3_REVISION      1U


//  ------------------------------------------------------------------
//  Message status bits (1:1 JAM parity)

#define SQ3ATTR_LOCAL       0x00000001UL   // Msg created locally
#define SQ3ATTR_INTRANSIT   0x00000002UL   // Msg is in-transit
#define SQ3ATTR_PRIVATE     0x00000004UL   // Private
#define SQ3ATTR_READ        0x00000008UL   // Read by addressee
#define SQ3ATTR_SENT        0x00000010UL   // Sent to remote
#define SQ3ATTR_KILLSENT    0x00000020UL   // Kill when sent
#define SQ3ATTR_ARCHIVESENT 0x00000040UL   // Archive when sent
#define SQ3ATTR_HOLD        0x00000080UL   // Hold for pick-up
#define SQ3ATTR_CRASH       0x00000100UL   // Crash
#define SQ3ATTR_IMMEDIATE   0x00000200UL   // Send Msg now, ignore restrictions
#define SQ3ATTR_DIRECT      0x00000400UL   // Send directly to destination
#define SQ3ATTR_GATE        0x00000800UL   // Send via gateway
#define SQ3ATTR_FILEREQUEST 0x00001000UL   // File request
#define SQ3ATTR_FILEATTACH  0x00002000UL   // File(s) attached to Msg
#define SQ3ATTR_TRUNCFILE   0x00004000UL   // Truncate file(s) when sent
#define SQ3ATTR_KILLFILE    0x00008000UL   // Delete file(s) when sent
#define SQ3ATTR_RECEIPTREQ  0x00010000UL   // Return receipt requested
#define SQ3ATTR_CONFIRMREQ  0x00020000UL   // Confirmation receipt requested
#define SQ3ATTR_ORPHAN      0x00040000UL   // Unknown destination
#define SQ3ATTR_ENCRYPT     0x00080000UL   // Msg text is encrypted
#define SQ3ATTR_COMPRESS    0x00100000UL   // Msg text is compressed
#define SQ3ATTR_ESCAPED     0x00200000UL   // Msg text is seven bit ASCII
#define SQ3ATTR_FPU         0x00400000UL   // Force pickup
#define SQ3ATTR_TYPELOCAL   0x00800000UL   // Msg is for local use only
#define SQ3ATTR_TYPEECHO    0x01000000UL   // Msg is for conference distribution
#define SQ3ATTR_TYPENET     0x02000000UL   // Msg is direct network mail
#define SQ3ATTR_NODISP      0x20000000UL   // Msg may not be displayed to user
#define SQ3ATTR_LOCKED      0x40000000UL   // Msg is locked, no editing possible
#define SQ3ATTR_DELETED     0x80000000UL   // Msg is deleted


//  ------------------------------------------------------------------
//  Message header subfield types (1:1 JAM / smapi sq3 parity)

#define SQ3SUB_OADDRESS               0
#define SQ3SUB_DADDRESS               1
#define SQ3SUB_SENDERNAME             2
#define SQ3SUB_RECEIVERNAME           3
#define SQ3SUB_MSGID                  4
#define SQ3SUB_REPLYID                5
#define SQ3SUB_SUBJECT                6
#define SQ3SUB_PID                    7
#define SQ3SUB_TRACE                  8
#define SQ3SUB_ENCLOSEDFILE           9
#define SQ3SUB_ENCLOSEDFILEWALIAS    10
#define SQ3SUB_ENCLOSEDFREQ          11
#define SQ3SUB_ENCLOSEDFILEWCARD     12
#define SQ3SUB_ENCLOSEDINDIRECFILE   13
#define SQ3SUB_EMBINDAT            1000
#define SQ3SUB_FTSKLUDGE           2000
#define SQ3SUB_SEENBY2D            2001
#define SQ3SUB_PATH2D              2002
#define SQ3SUB_FLAGS               2003
#define SQ3SUB_TZUTCINFO           2004


//  ------------------------------------------------------------------

struct Sq3Meta
{
    uint32_t date_created;
    uint32_t mod_counter;
    uint32_t active_msgs;
    uint32_t password_crc;
    uint32_t base_msg_num;
    uint32_t highwater_mark;
    uint32_t max_msg_num;
};


//  ------------------------------------------------------------------

struct Sq3Last
{
    uint32_t usercrc;
    uint32_t userid;
    uint32_t lastread;
    uint32_t highread;
};


//  ------------------------------------------------------------------

struct Sq3Data
{
    sqlite3* db;
    int islocked;
    int is_readonly;
    int lastrec_loaded;
    int timesposted;
    uint32_t cached_mod_counter;
    Sq3Last lastrec;
    Sq3Last orig_lastrec;
    Sq3Meta meta;

    sqlite3_stmt* stmt_get_meta;
    sqlite3_stmt* stmt_list_active;
    sqlite3_stmt* stmt_get_hdr;
    sqlite3_stmt* stmt_get_msg;
    sqlite3_stmt* stmt_get_subf;
    sqlite3_stmt* stmt_get_replynext;
    sqlite3_stmt* stmt_ins_msg;
    sqlite3_stmt* stmt_upd_msg;
    sqlite3_stmt* stmt_upd_hdr;
    sqlite3_stmt* stmt_ins_subf;
    sqlite3_stmt* stmt_del_subf;
    sqlite3_stmt* stmt_soft_del;
    sqlite3_stmt* stmt_hard_del;
    sqlite3_stmt* stmt_upd_timesread;
    sqlite3_stmt* stmt_get_lread;
    sqlite3_stmt* stmt_put_lread;
};


//  ------------------------------------------------------------------

struct Sq3Wide
{
    uint32_t usercrc;
    uint32_t userid;
    int lookreplies;
    int harddelete;
};


//  ------------------------------------------------------------------

class Sq3Area : public gmo_area
{

protected:

    Sq3Data* data;
    Sq3Wide* wide;

    void data_open();
    void data_close();

    bool build_db_path(char* out, size_t outsz) const;

    bool exec_sql(sqlite3* db, const char* sql);
    bool begin_txn();
    bool commit_txn();
    void rollback_txn();
    bool prepare_stmt(sqlite3_stmt*& stmt, const char* sql);
    void finalize_stmts();

    bool open_area(bool create_if_missing);
    bool raw_open(bool create_if_missing);
    void raw_close();

    bool load_meta();
    bool load_lastread();
    void save_lastread();

    void raw_scan(int __keep_index, int __scanpm = false);

    int load_message(int __mode, gmsg* __msg);
    void save_message(int __mode, gmsg* __msg);

    bool update_highwater_mark(bool reset);

public:

    Sq3Area()
    {
        wide = NULL;
        data = NULL;
    }
    virtual ~Sq3Area();

    virtual bool issoftdelete() const
    {
        return false;
    }

    //  ----------------------------------------------------------------
    //  Messagebase member functions

    void open();
    void close();

    void suspend();
    void resume();

    void lock();
    void unlock();

    void scan();
    void scan_area();
    void scan_area_pm();

    int load_hdr(gmsg* msg);
    int load_msg(gmsg* msg);

    void save_hdr(int mode, gmsg* msg);
    void save_msg(int mode, gmsg* msg);

    void del_msg(gmsg* msg);

    void new_msgno(gmsg* msg);
    char* user_lookup(char* lookfor);
    int renumber();

    void update_timesread(gmsg* msg);

    Line* make_dump_msg(Line*& lin, gmsg* msg, char* lng_head);

    void set_highwater_mark();
    void reset_highwater_mark();
};


//  ------------------------------------------------------------------

extern Sq3Wide* sq3wide;

void Sq3Init(int harddelete);
void Sq3Exit();

Sq3Wide* sq3_ensure_wide();
char* sq3_strlwr(char* str);
uint32_t sq3_crc32(const byte* data, size_t len);
uint32_t sq3_crc32(const char* str);
uint32_t sq3_now_ts();

//  ------------------------------------------------------------------

#endif // defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

#endif // __GM_SQ3_H

//  ------------------------------------------------------------------
