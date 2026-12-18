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
//  SQLite3 (.sq3) msgbase implementation, utilities.
//  ------------------------------------------------------------------

#if defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

#include <cstring>
#include <string>
#include <vector>
#include <gmemdbg.h>
#include <gdbgtrk.h>
#include <gutlmisc.h>

#include <gmosq3.h>


//  ------------------------------------------------------------------

char* Sq3Area::user_lookup(char* lookfor)
{
    NW(lookfor);
    return NULL;
}


//  ------------------------------------------------------------------

int Sq3Area::renumber()
{
    return false;
}


//  ------------------------------------------------------------------

namespace {

static std::string sq3_dump_col_str(sqlite3_stmt* stmt, int col)
{
    if(sqlite3_column_type(stmt, col) == SQLITE_NULL)
        return std::string();
    int n = sqlite3_column_bytes(stmt, col);
    const char* p = (const char*)sqlite3_column_blob(stmt, col);
    return (n > 0 && p) ? std::string(p, (size_t)n) : std::string();
}

} // namespace


//  ------------------------------------------------------------------

Line* Sq3Area::make_dump_msg(Line*& lin, gmsg* __msg, char* lng_head)
{
    GFTRK("Sq3Area::make_dump_msg");

    if(!data || (data->db == NULL) || (__msg == NULL))
    {
        GFTRK(0);
        return NULL;
    }

    load_meta();

    static const char* msg_sql =
        "SELECT is_deleted, user_crc, revision, reserved_word, times_read, msgid_crc, "
        "       reply_crc, reply_to, reply_1st, reply_next, date_written, "
        "       date_received, date_processed, attribute, attribute2, "
        "       password_crc, cost, sender_name, receiver_name, subject, "
        "       orig_addr, dest_addr, body "
        "FROM messages WHERE msg_num = ?;";

    sqlite3_stmt* stmt = NULL;
    if(sqlite3_prepare_v2(data->db, msg_sql, -1, &stmt, NULL) != SQLITE_OK)
    {
        GFTRK(0);
        return NULL;
    }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)__msg->msgno);
    if(sqlite3_step(stmt) != SQLITE_ROW)
    {
        sqlite3_finalize(stmt);
        GFTRK(0);
        return NULL;
    }

    uint32_t is_deleted     = (uint32_t)sqlite3_column_int64(stmt, 0);
    uint32_t user_crc       = (uint32_t)sqlite3_column_int64(stmt, 1);
    uint32_t revision       = (uint32_t)sqlite3_column_int64(stmt, 2);
    uint32_t reserved_word  = (uint32_t)sqlite3_column_int64(stmt, 3);
    uint32_t times_read     = (uint32_t)sqlite3_column_int64(stmt, 4);
    uint32_t msgid_crc      = (uint32_t)sqlite3_column_int64(stmt, 5);
    uint32_t reply_crc      = (uint32_t)sqlite3_column_int64(stmt, 6);
    uint32_t reply_to       = (uint32_t)sqlite3_column_int64(stmt, 7);
    uint32_t reply_1st      = (uint32_t)sqlite3_column_int64(stmt, 8);
    uint32_t reply_next     = (uint32_t)sqlite3_column_int64(stmt, 9);
    uint32_t date_written   = (uint32_t)sqlite3_column_int64(stmt, 10);
    uint32_t date_received  = (uint32_t)sqlite3_column_int64(stmt, 11);
    uint32_t date_processed = (uint32_t)sqlite3_column_int64(stmt, 12);
    uint32_t attribute      = (uint32_t)sqlite3_column_int64(stmt, 13);
    uint32_t attribute2     = (uint32_t)sqlite3_column_int64(stmt, 14);
    uint32_t password_crc   = (uint32_t)sqlite3_column_int64(stmt, 15);
    uint32_t cost           = (uint32_t)sqlite3_column_int64(stmt, 16);

    std::string sender   = sq3_dump_col_str(stmt, 17);
    std::string receiver = sq3_dump_col_str(stmt, 18);
    std::string subject  = sq3_dump_col_str(stmt, 19);
    std::string oaddr    = sq3_dump_col_str(stmt, 20);
    std::string daddr    = sq3_dump_col_str(stmt, 21);

    int body_bytes = sqlite3_column_bytes(stmt, 22);
    const char* body_ptr = (const char*)sqlite3_column_blob(stmt, 22);
    uint32_t body_len = (body_bytes > 0 && body_ptr) ? (uint32_t)body_bytes : 0;

    throw_free(__msg->txt);
    __msg->txt = (char*)throw_calloc(1, (size_t)body_len + 16);
    if(body_len > 0)
        memcpy(__msg->txt, body_ptr, body_len);

    sqlite3_finalize(stmt);

    Path dbpath;
    if(!build_db_path(dbpath, sizeof(dbpath)))
        strxcpy(dbpath, real_path(), sizeof(dbpath));

    char buf[100];
    Line* line = lin = AddLine(NULL, "Hexdump of SQLite3 (.sq3) message header, subfields and text");
    AddLineF(line, "------------------------------------------------------------------------------");
    line = AddLine(line, "");
    AddLineF(line, "Msgbase       : %s", dbpath);
    AddLineF(line, "IsDeleted     : %u", (unsigned)is_deleted);
    AddLineF(line, "UserCRC       : %08Xh", (unsigned)user_crc);
    AddLineF(line, "Revision      : %u", (unsigned)revision);
    AddLineF(line, "ReservedWord  : %u", (unsigned)reserved_word);
    AddLineF(line, "TimesRead     : %u", (unsigned)times_read);
    AddLineF(line, "MSGIDcrc      : %08Xh", (unsigned)msgid_crc);
    AddLineF(line, "REPLYcrc      : %08Xh", (unsigned)reply_crc);
    AddLineF(line, "ReplyTo       : %u", (unsigned)reply_to);
    AddLineF(line, "Reply1st      : %u", (unsigned)reply_1st);
    AddLineF(line, "ReplyNext     : %u", (unsigned)reply_next);
    AddLineF(line, "DateWritten   : %s (%08Xh)", TimeToStr(buf, (time32_t)date_written),   (unsigned)date_written);
    AddLineF(line, "DateReceived  : %s (%08Xh)", TimeToStr(buf, (time32_t)date_received),  (unsigned)date_received);
    AddLineF(line, "DateProcessed : %s (%08Xh)", TimeToStr(buf, (time32_t)date_processed), (unsigned)date_processed);
    AddLineF(line, "MessageNumber : %u", (unsigned)__msg->msgno);
    AddLineF(line, "Attribute     : %08Xh (%sb)", (unsigned)attribute,  ltob(buf, attribute, 0));
    AddLineF(line, "Attribute2    : %08Xh (%sb)", (unsigned)attribute2, ltob(buf, attribute2, 0));
    AddLineF(line, "TxtLen        : %u", (unsigned)body_len);
    AddLineF(line, "PasswordCRC   : %08Xh", (unsigned)password_crc);
    AddLineF(line, "Cost          : %u", (unsigned)cost);
    AddLineF(line, "SenderName    : %s", sender.c_str());
    AddLineF(line, "ReceiverName  : %s", receiver.c_str());
    AddLineF(line, "Subject       : %s", subject.c_str());
    AddLineF(line, "OrigAddr      : %s", oaddr.c_str());
    AddLineF(line, "DestAddr      : %s", daddr.c_str());
    line = AddLine(line, "");
    AddLineF(line, "Lastread Record:");
    line = AddLine(line, "");
    AddLineF(line, "UserCrc       : %08Xh", (unsigned)data->lastrec.usercrc);
    AddLineF(line, "UserId        : %08Xh", (unsigned)data->lastrec.userid);
    AddLineF(line, "Lastread      : %u", (unsigned)data->lastrec.lastread);
    AddLineF(line, "Highread      : %u", (unsigned)data->lastrec.highread);
    line = AddLine(line, "");
    AddLineF(line, "Base Header (area_meta):");
    line = AddLine(line, "");
    AddLineF(line, "DateCreated   : %s (%08Xh)", TimeToStr(buf, (time32_t)data->meta.date_created), (unsigned)data->meta.date_created);
    AddLineF(line, "ModCounter    : %u", (unsigned)data->meta.mod_counter);
    AddLineF(line, "ActiveMsgs    : %u", (unsigned)data->meta.active_msgs);
    AddLineF(line, "PasswordCRC   : %08Xh", (unsigned)data->meta.password_crc);
    AddLineF(line, "BaseMsgNum    : %u", (unsigned)data->meta.base_msg_num);
    AddLineF(line, "HighWaterMark : %u", (unsigned)data->meta.highwater_mark);
    AddLineF(line, "MaxMsgNum     : %u", (unsigned)data->meta.max_msg_num);
    line = AddLine(line, "");
    AddLineF(line, "Subfields:");
    line = AddLine(line, "");

    static const char* sf_sql =
        "SELECT seq, lo_id, hi_id, data FROM message_subfields "
        "WHERE msg_num = ? ORDER BY seq ASC;";
    if(prepare_stmt(data->stmt_get_subf, sf_sql))
    {
        sqlite3_bind_int64(data->stmt_get_subf, 1, (sqlite3_int64)__msg->msgno);
        while(sqlite3_step(data->stmt_get_subf) == SQLITE_ROW)
        {
            uint32_t seq   = (uint32_t)sqlite3_column_int64(data->stmt_get_subf, 0);
            uint32_t lo_id = (uint32_t)sqlite3_column_int64(data->stmt_get_subf, 1);
            uint32_t hi_id = (uint32_t)sqlite3_column_int64(data->stmt_get_subf, 2);
            int dlen       = sqlite3_column_bytes(data->stmt_get_subf, 3);
            const char* dp = (const char*)sqlite3_column_blob(data->stmt_get_subf, 3);
            int show_len   = (dlen > 60) ? 60 : (dlen > 0 ? dlen : 0);
            AddLineF(line, "#%03u %05u:%05u [%3d]: \"%-*.*s\"",
                     (unsigned)seq, (unsigned)lo_id, (unsigned)hi_id, dlen,
                     show_len, show_len, dp ? dp : "");
        }
        sqlite3_reset(data->stmt_get_subf);
    }

    if(lng_head)
    {
        line = AddLine(line, "");
        AddLine(line, lng_head);
    }

    GFTRK(0);
    return line;
}


//  ------------------------------------------------------------------

#else
struct sq3_disabled_tu_5;
#endif // defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

//  ------------------------------------------------------------------
