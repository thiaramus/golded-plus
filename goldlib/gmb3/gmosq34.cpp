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
//  SQLite3 (.sq3) msgbase implementation, save/delete.
//  ------------------------------------------------------------------

#if defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <gmemdbg.h>
#include <gdbgtrk.h>
#include <gdbgerr.h>
#include <gcrcall.h>
#include <gstrall.h>
#include <gtxtpara.h>
#include <gutlmisc.h>
#include <gmosq3.h>


//  ------------------------------------------------------------------

namespace {

struct Sq3SubfItem
{
    uint32_t lo_id;
    uint32_t hi_id;
    std::string data;
};

static void sq3_bind_opt_blob(sqlite3_stmt* stmt, int col, const char* str)
{
    if(str && *str)
        sqlite3_bind_blob(stmt, col, str, (int)strlen(str), SQLITE_TRANSIENT);
    else
        sqlite3_bind_null(stmt, col);
}

static uint32_t sq3_build_attr(const gmsg* msg, int is_net, int is_echo)
{
    uint32_t attr = 0;

    attr |= msg->attr.loc() ? SQ3ATTR_LOCAL       : 0UL;
    attr |= msg->attr.trs() ? SQ3ATTR_INTRANSIT   : 0UL;
    attr |= msg->attr.pvt() ? SQ3ATTR_PRIVATE     : 0UL;
    attr |= msg->attr.rcv() ? SQ3ATTR_READ        : 0UL;
    attr |= msg->attr.snt() ? SQ3ATTR_SENT        : 0UL;
    attr |= msg->attr.k_s() ? SQ3ATTR_KILLSENT    : 0UL;
    attr |= msg->attr.a_s() ? SQ3ATTR_ARCHIVESENT : 0UL;
    attr |= msg->attr.hld() ? SQ3ATTR_HOLD        : 0UL;
    attr |= msg->attr.cra() ? SQ3ATTR_CRASH       : 0UL;
    attr |= msg->attr.imm() ? SQ3ATTR_IMMEDIATE   : 0UL;
    attr |= msg->attr.dir() ? SQ3ATTR_DIRECT      : 0UL;
    attr |= msg->attr.zon() ? SQ3ATTR_GATE        : 0UL;
    attr |= msg->attr.frq() ? SQ3ATTR_FILEREQUEST : 0UL;
    attr |= msg->attr.att() ? SQ3ATTR_FILEATTACH  : 0UL;
    attr |= msg->attr.tfs() ? SQ3ATTR_TRUNCFILE   : 0UL;
    attr |= msg->attr.kfs() ? SQ3ATTR_KILLFILE    : 0UL;
    attr |= msg->attr.rrq() ? SQ3ATTR_RECEIPTREQ  : 0UL;
    attr |= msg->attr.cfm() ? SQ3ATTR_CONFIRMREQ  : 0UL;
    attr |= msg->attr.orp() ? SQ3ATTR_ORPHAN      : 0UL;
    attr |= msg->attr.lok() ? SQ3ATTR_LOCKED      : 0UL;
    attr |= msg->attr.del() ? SQ3ATTR_DELETED     : 0UL;

    if(is_net)
        attr |= SQ3ATTR_TYPENET;
    else if(is_echo)
        attr |= SQ3ATTR_TYPEECHO;
    else
        attr |= SQ3ATTR_TYPELOCAL;

    return attr;
}

} // namespace


//  ------------------------------------------------------------------

void Sq3Area::lock()
{
    GFTRK("Sq3Area::lock");

    // Do NOT hold an open SQLite BEGIN IMMEDIATE transaction here;
    // GoldED+ holds AA->Lock() across interactive UI prompts.
    if(data != NULL)
    {
        data->islocked = true;
        if(data->db != NULL)
        {
            if(load_meta() && (data->meta.mod_counter != data->cached_mod_counter))
                scan();
        }
    }

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::unlock()
{
    GFTRK("Sq3Area::unlock");

    if(data != NULL)
        data->islocked = false;

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::save_message(int __mode, gmsg* __msg)
{
    GFTRK("Sq3Area::save_message");

    if(!__msg)
    {
        GFTRK(0);
        return;
    }

    if(__mode & GMSG_DELETE)
    {
        del_msg(__msg);
        GFTRK(0);
        return;
    }

    if(!data || (data->db == NULL))
    {
        GFTRK(0);
        return;
    }

    bool is_new = (__mode & GMSG_NEW) != 0;
    bool with_txt = (__mode & GMSG_TXT) != 0;

    std::vector<Sq3SubfItem> subfields;
    std::string body;
    std::string msgid_full;
    std::string reply_full;

    if(with_txt)
    {
        __msg->msgids[0] = NUL;
        __msg->replys[0] = NUL;

        GParagraph _para;
        if(WideDispsoftcr)
            _para.softcr = SOFTCR;

        char* _txtcpy = NULL;
        if(__msg->txt)
        {
            _txtcpy = throw_strdup(__msg->txt);
            _para.ConvertText(_txtcpy, strlen(_txtcpy));
            _para.CheckCtrlLines();
        }

        // First pass: extract addressing & MSGID metadata
        int _line = 0;
        GParaData* _pdptr = _para.paraidx;
        while(_line < _para.lines)
        {
            if(_pdptr->control > CTRL_KLUDGE)
            {
                word fmpt, topt;
                char buf1[201], buf2[201];
                switch(_pdptr->control)
                {
                case CTRL_INTL:
                    fmpt = __msg->orig.point;
                    topt = __msg->dest.point;
                    if(sscanf(_pdptr->text + 6, "%200s %200s", buf1, buf2) == 2)
                    {
                        __msg->dest.set(buf1);
                        __msg->orig.set(buf2);
                        __msg->orig.point = fmpt;
                        __msg->dest.point = topt;
                    }
                    break;
                case CTRL_FMPT:
                    __msg->orig.point = atow(_pdptr->text + 6);
                    break;
                case CTRL_TOPT:
                    __msg->dest.point = atow(_pdptr->text + 6);
                    break;
                case CTRL_MSGID:
                    __msg->msgid.reset(_pdptr->text + 8, __msg->odom);
                    break;
                }
            }
            _pdptr++;
            _line++;
        }

        // Second pass: collect kludge subfields (never duplicating OADDR/DADDR/SENDER/RECEIVER/SUBJECT)
        _line = 0;
        _pdptr = _para.paraidx;
        while(_line < _para.lines)
        {
            if(_pdptr->control > CTRL_KLUDGE)
            {
                uint _offset = 0;
                uint32_t _loid = 0;
                switch(_pdptr->control)
                {
                case CTRL_INTL:
                case CTRL_FMPT:
                case CTRL_TOPT:
                    if(!isecho())
                    {
                        // Stripped: stored in orig_addr / dest_addr columns
                    }
                    else
                    {
                        _loid = SQ3SUB_FTSKLUDGE;
                        _offset = 1;
                    }
                    break;
                case CTRL_MSGID:
                    _loid = SQ3SUB_MSGID;
                    _offset = 8;
                    if(_pdptr->length >= _offset)
                    {
                        msgid_full.assign(_pdptr->text + _offset, _pdptr->length - _offset);
                        strxcpy(__msg->msgids, msgid_full.c_str(), sizeof(__msg->msgids));
                    }
                    break;
                case CTRL_REPLY:
                    _loid = SQ3SUB_REPLYID;
                    _offset = 8;
                    if(_pdptr->length >= _offset)
                    {
                        reply_full.assign(_pdptr->text + _offset, _pdptr->length - _offset);
                        strxcpy(__msg->replys, reply_full.c_str(), sizeof(__msg->replys));
                    }
                    break;
                case CTRL_PID:
                    _loid = SQ3SUB_PID;
                    _offset = 6;
                    break;
                case CTRL_VIA:
                    _loid = SQ3SUB_TRACE;
                    _offset = 5;
                    break;
                case CTRL_SEENBY:
                    _loid = SQ3SUB_SEENBY2D;
                    _offset = 9;
                    break;
                case CTRL_SEENBY1:
                    _loid = SQ3SUB_SEENBY2D;
                    _offset = 10;
                    break;
                case CTRL_PATH:
                    _loid = SQ3SUB_PATH2D;
                    _offset = 7;
                    break;
                case CTRL_FLAGS:
                    _loid = SQ3SUB_FLAGS;
                    _offset = 7;
                    break;
                case CTRL_TZUTC:
                    _loid = SQ3SUB_TZUTCINFO;
                    _offset = 8;
                    break;
                default:
                    _loid = SQ3SUB_FTSKLUDGE;
                    _offset = 1;
                    break;
                }

                if(_offset && (_pdptr->length >= _offset))
                {
                    Sq3SubfItem item;
                    item.lo_id = _loid;
                    item.hi_id = 0;
                    item.data.assign(_pdptr->text + _offset, _pdptr->length - _offset);
                    subfields.push_back(item);
                }
            }
            else
            {
                body.append(_pdptr->text, _pdptr->length);
                body.push_back(CR);
            }
            _pdptr++;
            _line++;
        }

        throw_xrelease(_txtcpy);
    }

    char oaddr_buf[128];
    char daddr_buf[128];
    oaddr_buf[0] = NUL;
    daddr_buf[0] = NUL;

    if(__msg->orig.net)
        __msg->orig.make_string(oaddr_buf, __msg->odom);
    if(__msg->dest.net)
        __msg->dest.make_string(daddr_buf, __msg->ddom);

    uint32_t attr = sq3_build_attr(__msg, isnet(), isecho());
    uint32_t user_crc = sq3_crc32(__msg->to);
    uint32_t msgid_crc = with_txt
        ? (msgid_full.empty() ? 0xFFFFFFFFUL : sq3_crc32((const byte*)msgid_full.data(), msgid_full.size()))
        : sq3_crc32(__msg->msgids);
    uint32_t reply_crc = with_txt
        ? (reply_full.empty() ? 0xFFFFFFFFUL : sq3_crc32((const byte*)reply_full.data(), reply_full.size()))
        : sq3_crc32(__msg->replys);

    uint32_t prev_cached_mod = data->cached_mod_counter;

    if(!begin_txn())
    {
        GFTRK(0);
        return;
    }

    if(!load_meta())
    {
        rollback_txn();
        GFTRK(0);
        return;
    }

    uint32_t db_mod_before = data->meta.mod_counter;

    if(is_new)
    {
        uint32_t new_msgno = (data->meta.max_msg_num < data->meta.base_msg_num)
                                 ? data->meta.base_msg_num
                                 : (data->meta.max_msg_num + 1);
        __msg->msgno = new_msgno;
        __msg->txtstart = 0;
        __msg->txtlength = (int32_t)body.size();

        static const char* ins_sql =
            "INSERT INTO messages "
            "(msg_num, is_deleted, user_crc, revision, reserved_word, times_read, "
            " msgid_crc, reply_crc, reply_to, reply_1st, reply_next, date_written, "
            " date_received, date_processed, attribute, attribute2, password_crc, cost, "
            " sender_name, receiver_name, subject, orig_addr, dest_addr, body) "
            "VALUES (?, 0, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 4294967295, ?, "
            " ?, ?, ?, ?, ?, ?);";

        if(!prepare_stmt(data->stmt_ins_msg, ins_sql))
        {
            rollback_txn();
            GFTRK(0);
            return;
        }

        sqlite3_bind_int64(data->stmt_ins_msg, 1,  (sqlite3_int64)new_msgno);
        sqlite3_bind_int64(data->stmt_ins_msg, 2,  (sqlite3_int64)user_crc);
        sqlite3_bind_int64(data->stmt_ins_msg, 3,  (sqlite3_int64)SQ3_REVISION);
        sqlite3_bind_int64(data->stmt_ins_msg, 4,  (sqlite3_int64)(uint32_t)__msg->timesread);
        sqlite3_bind_int64(data->stmt_ins_msg, 5,  (sqlite3_int64)msgid_crc);
        sqlite3_bind_int64(data->stmt_ins_msg, 6,  (sqlite3_int64)reply_crc);
        sqlite3_bind_int64(data->stmt_ins_msg, 7,  (sqlite3_int64)__msg->link.to());
        sqlite3_bind_int64(data->stmt_ins_msg, 8,  (sqlite3_int64)__msg->link.first());
        sqlite3_bind_int64(data->stmt_ins_msg, 9,  (sqlite3_int64)__msg->link.next());
        sqlite3_bind_int64(data->stmt_ins_msg, 10, (sqlite3_int64)(uint32_t)__msg->written);
        sqlite3_bind_int64(data->stmt_ins_msg, 11, (sqlite3_int64)(uint32_t)__msg->received);
        sqlite3_bind_int64(data->stmt_ins_msg, 12, (sqlite3_int64)(uint32_t)__msg->arrived);
        sqlite3_bind_int64(data->stmt_ins_msg, 13, (sqlite3_int64)attr);
        sqlite3_bind_int64(data->stmt_ins_msg, 14, (sqlite3_int64)(uint32_t)__msg->cost);
        sq3_bind_opt_blob(data->stmt_ins_msg,  15, __msg->by);
        sq3_bind_opt_blob(data->stmt_ins_msg,  16, __msg->to);
        sq3_bind_opt_blob(data->stmt_ins_msg,  17, __msg->re);
        sq3_bind_opt_blob(data->stmt_ins_msg,  18, oaddr_buf);
        sq3_bind_opt_blob(data->stmt_ins_msg,  19, daddr_buf);
        sqlite3_bind_blob(data->stmt_ins_msg,  20,
                          body.empty() ? (const void*)"" : (const void*)body.data(),
                          (int)body.size(), SQLITE_TRANSIENT);

        int rc = sqlite3_step(data->stmt_ins_msg);
        sqlite3_reset(data->stmt_ins_msg);
        if(rc != SQLITE_DONE)
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
    }
    else
    {
        if(__msg->msgno == 0)
        {
            rollback_txn();
            GFTRK(0);
            return;
        }

        if(with_txt)
        {
            __msg->txtstart = 0;
            __msg->txtlength = (int32_t)body.size();

            static const char* upd_sql =
                "UPDATE messages SET "
                " user_crc = ?, times_read = ?, msgid_crc = ?, reply_crc = ?, "
                " reply_to = ?, reply_1st = ?, reply_next = ?, "
                " date_written = ?, date_received = ?, date_processed = ?, "
                " attribute = ?, cost = ?, sender_name = ?, receiver_name = ?, "
                " subject = ?, orig_addr = ?, dest_addr = ?, body = ? "
                "WHERE msg_num = ? AND is_deleted = 0;";

            if(!prepare_stmt(data->stmt_upd_msg, upd_sql))
            {
                rollback_txn();
                GFTRK(0);
                return;
            }

            sqlite3_bind_int64(data->stmt_upd_msg, 1,  (sqlite3_int64)user_crc);
            sqlite3_bind_int64(data->stmt_upd_msg, 2,  (sqlite3_int64)(uint32_t)__msg->timesread);
            sqlite3_bind_int64(data->stmt_upd_msg, 3,  (sqlite3_int64)msgid_crc);
            sqlite3_bind_int64(data->stmt_upd_msg, 4,  (sqlite3_int64)reply_crc);
            sqlite3_bind_int64(data->stmt_upd_msg, 5,  (sqlite3_int64)__msg->link.to());
            sqlite3_bind_int64(data->stmt_upd_msg, 6,  (sqlite3_int64)__msg->link.first());
            sqlite3_bind_int64(data->stmt_upd_msg, 7,  (sqlite3_int64)__msg->link.next());
            sqlite3_bind_int64(data->stmt_upd_msg, 8,  (sqlite3_int64)(uint32_t)__msg->written);
            sqlite3_bind_int64(data->stmt_upd_msg, 9,  (sqlite3_int64)(uint32_t)__msg->received);
            sqlite3_bind_int64(data->stmt_upd_msg, 10, (sqlite3_int64)(uint32_t)__msg->arrived);
            sqlite3_bind_int64(data->stmt_upd_msg, 11, (sqlite3_int64)attr);
            sqlite3_bind_int64(data->stmt_upd_msg, 12, (sqlite3_int64)(uint32_t)__msg->cost);
            sq3_bind_opt_blob(data->stmt_upd_msg,  13, __msg->by);
            sq3_bind_opt_blob(data->stmt_upd_msg,  14, __msg->to);
            sq3_bind_opt_blob(data->stmt_upd_msg,  15, __msg->re);
            sq3_bind_opt_blob(data->stmt_upd_msg,  16, oaddr_buf);
            sq3_bind_opt_blob(data->stmt_upd_msg,  17, daddr_buf);
            sqlite3_bind_blob(data->stmt_upd_msg,  18,
                              body.empty() ? (const void*)"" : (const void*)body.data(),
                              (int)body.size(), SQLITE_TRANSIENT);
            sqlite3_bind_int64(data->stmt_upd_msg, 19, (sqlite3_int64)__msg->msgno);

            int rc = sqlite3_step(data->stmt_upd_msg);
            sqlite3_reset(data->stmt_upd_msg);
            if(rc != SQLITE_DONE)
            {
                rollback_txn();
                GFTRK(0);
                return;
            }
        }
        else
        {
            static const char* hdr_sql =
                "UPDATE messages SET "
                " user_crc = ?, times_read = ?, "
                " reply_to = ?, reply_1st = ?, reply_next = ?, "
                " date_written = ?, date_received = ?, date_processed = ?, "
                " attribute = ?, cost = ?, sender_name = ?, receiver_name = ?, "
                " subject = ?, orig_addr = ?, dest_addr = ? "
                "WHERE msg_num = ? AND is_deleted = 0;";

            if(!prepare_stmt(data->stmt_upd_hdr, hdr_sql))
            {
                rollback_txn();
                GFTRK(0);
                return;
            }

            sqlite3_bind_int64(data->stmt_upd_hdr, 1,  (sqlite3_int64)user_crc);
            sqlite3_bind_int64(data->stmt_upd_hdr, 2,  (sqlite3_int64)(uint32_t)__msg->timesread);
            sqlite3_bind_int64(data->stmt_upd_hdr, 3,  (sqlite3_int64)__msg->link.to());
            sqlite3_bind_int64(data->stmt_upd_hdr, 4,  (sqlite3_int64)__msg->link.first());
            sqlite3_bind_int64(data->stmt_upd_hdr, 5,  (sqlite3_int64)__msg->link.next());
            sqlite3_bind_int64(data->stmt_upd_hdr, 6,  (sqlite3_int64)(uint32_t)__msg->written);
            sqlite3_bind_int64(data->stmt_upd_hdr, 7,  (sqlite3_int64)(uint32_t)__msg->received);
            sqlite3_bind_int64(data->stmt_upd_hdr, 8,  (sqlite3_int64)(uint32_t)__msg->arrived);
            sqlite3_bind_int64(data->stmt_upd_hdr, 9,  (sqlite3_int64)attr);
            sqlite3_bind_int64(data->stmt_upd_hdr, 10, (sqlite3_int64)(uint32_t)__msg->cost);
            sq3_bind_opt_blob(data->stmt_upd_hdr,  11, __msg->by);
            sq3_bind_opt_blob(data->stmt_upd_hdr,  12, __msg->to);
            sq3_bind_opt_blob(data->stmt_upd_hdr,  13, __msg->re);
            sq3_bind_opt_blob(data->stmt_upd_hdr,  14, oaddr_buf);
            sq3_bind_opt_blob(data->stmt_upd_hdr,  15, daddr_buf);
            sqlite3_bind_int64(data->stmt_upd_hdr, 16, (sqlite3_int64)__msg->msgno);

            int rc = sqlite3_step(data->stmt_upd_hdr);
            sqlite3_reset(data->stmt_upd_hdr);
            if(rc != SQLITE_DONE)
            {
                rollback_txn();
                GFTRK(0);
                return;
            }
        }

        if(sqlite3_changes(data->db) == 0)
        {
            rollback_txn();
            scan();
            GFTRK(0);
            return;
        }
    }

    if(with_txt)
    {
        if(!is_new)
        {
            static const char* del_sf_sql = "DELETE FROM message_subfields WHERE msg_num = ?;";
            if(!prepare_stmt(data->stmt_del_subf, del_sf_sql))
            {
                rollback_txn();
                GFTRK(0);
                return;
            }
            sqlite3_bind_int64(data->stmt_del_subf, 1, (sqlite3_int64)__msg->msgno);
            int rc = sqlite3_step(data->stmt_del_subf);
            sqlite3_reset(data->stmt_del_subf);
            if(rc != SQLITE_DONE)
            {
                rollback_txn();
                GFTRK(0);
                return;
            }
        }

        static const char* ins_sf_sql =
            "INSERT INTO message_subfields (msg_num, seq, lo_id, hi_id, data) "
            "VALUES (?, ?, ?, ?, ?);";

        for(size_t i = 0; i < subfields.size(); i++)
        {
            if(!prepare_stmt(data->stmt_ins_subf, ins_sf_sql))
            {
                rollback_txn();
                GFTRK(0);
                return;
            }
            sqlite3_bind_int64(data->stmt_ins_subf, 1, (sqlite3_int64)__msg->msgno);
            sqlite3_bind_int64(data->stmt_ins_subf, 2, (sqlite3_int64)i);
            sqlite3_bind_int64(data->stmt_ins_subf, 3, (sqlite3_int64)subfields[i].lo_id);
            sqlite3_bind_int64(data->stmt_ins_subf, 4, (sqlite3_int64)subfields[i].hi_id);
            sqlite3_bind_blob(data->stmt_ins_subf,  5,
                              subfields[i].data.empty() ? (const void*)"" : (const void*)subfields[i].data.data(),
                              (int)subfields[i].data.size(), SQLITE_TRANSIENT);

            int rc = sqlite3_step(data->stmt_ins_subf);
            sqlite3_reset(data->stmt_ins_subf);
            if(rc != SQLITE_DONE)
            {
                rollback_txn();
                GFTRK(0);
                return;
            }
        }
    }

    if(is_new)
    {
        uint32_t clamp_hwm = (__msg->msgno > 0) ? (__msg->msgno - 1) : 0;
        char meta_sql[256];
        snprintf(meta_sql, sizeof(meta_sql),
                 "UPDATE area_meta "
                 "SET mod_counter = mod_counter + 1, "
                 "    active_msgs = active_msgs + 1, "
                 "    max_msg_num = MAX(max_msg_num, %lu), "
                 "    highwater_mark = MIN(highwater_mark, %lu) "
                 "WHERE id = 1;",
                 (unsigned long)__msg->msgno,
                 (unsigned long)clamp_hwm);

        if(!exec_sql(data->db, meta_sql) || !commit_txn())
        {
            rollback_txn();
            GFTRK(0);
            return;
        }

        data->timesposted++;
        load_meta();
        data->cached_mod_counter = data->meta.mod_counter;

        if(Msgn)
        {
            if(prev_cached_mod != db_mod_before)
                scan();
            else
                Msgn->Append(__msg->msgno);
        }
    }
    else
    {
        bool ok = false;
        if(__msg->attr.uns())
        {
            uint32_t clamp_hwm = (__msg->msgno > 0) ? (__msg->msgno - 1) : 0;
            char meta_sql[256];
            snprintf(meta_sql, sizeof(meta_sql),
                     "UPDATE area_meta "
                     "SET mod_counter = mod_counter + 1, "
                     "    highwater_mark = MIN(highwater_mark, %lu) "
                     "WHERE id = 1;",
                     (unsigned long)clamp_hwm);
            ok = exec_sql(data->db, meta_sql);
        }
        else
        {
            ok = exec_sql(data->db, "UPDATE area_meta SET mod_counter = mod_counter + 1 WHERE id = 1;");
        }

        if(!ok || !commit_txn())
        {
            rollback_txn();
            GFTRK(0);
            return;
        }

        load_meta();
        data->cached_mod_counter = data->meta.mod_counter;
    }

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::save_hdr(int __mode, gmsg* __msg)
{
    GFTRK("Sq3Area::save_hdr");
    save_message(__mode | GMSG_HDR, __msg);
    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::save_msg(int __mode, gmsg* __msg)
{
    GFTRK("Sq3Area::save_msg");
    save_message(__mode | GMSG_HDRTXT, __msg);
    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::del_msg(gmsg* __msg)
{
    GFTRK("Sq3Area::del_msg");

    if(!data || (data->db == NULL) || (__msg == NULL) || (__msg->msgno == 0))
    {
        GFTRK(0);
        return;
    }

    if(!begin_txn())
    {
        GFTRK(0);
        return;
    }

    bool row_exists = false;
    bool was_active = false;
    uint32_t reply_next = 0;
    {
        sqlite3_stmt* sel_stmt = NULL;
        if(sqlite3_prepare_v2(data->db,
                              "SELECT is_deleted, reply_to, reply_1st, reply_next "
                              "FROM messages WHERE msg_num = ?;",
                              -1, &sel_stmt, NULL) != SQLITE_OK)
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
        sqlite3_bind_int64(sel_stmt, 1, (sqlite3_int64)__msg->msgno);
        int sel_rc = sqlite3_step(sel_stmt);
        if(sel_rc == SQLITE_ROW)
        {
            row_exists = true;
            was_active = (sqlite3_column_int(sel_stmt, 0) == 0);
            reply_next = (uint32_t)sqlite3_column_int64(sel_stmt, 3);
        }
        sqlite3_finalize(sel_stmt);
        if((sel_rc != SQLITE_ROW) && (sel_rc != SQLITE_DONE))
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
    }

    bool hard_del = (wide && wide->harddelete);
    if(row_exists && (hard_del || was_active))
    {
        uint32_t splice_next = (reply_next == __msg->msgno) ? 0 : reply_next;
        static const char* splice_sqls[2] = {
            "UPDATE messages SET reply_1st = ? WHERE reply_1st = ? AND msg_num != ?;",
            "UPDATE messages SET reply_next = ? WHERE reply_next = ? AND msg_num != ?;"
        };
        for(int s = 0; s < 2; s++)
        {
            sqlite3_stmt* sp_stmt = NULL;
            if(sqlite3_prepare_v2(data->db, splice_sqls[s], -1, &sp_stmt, NULL) != SQLITE_OK)
            {
                rollback_txn();
                GFTRK(0);
                return;
            }
            sqlite3_bind_int64(sp_stmt, 1, (sqlite3_int64)splice_next);
            sqlite3_bind_int64(sp_stmt, 2, (sqlite3_int64)__msg->msgno);
            sqlite3_bind_int64(sp_stmt, 3, (sqlite3_int64)__msg->msgno);
            int sp_rc = sqlite3_step(sp_stmt);
            sqlite3_finalize(sp_stmt);
            if(sp_rc != SQLITE_DONE)
            {
                rollback_txn();
                GFTRK(0);
                return;
            }
        }
    }

    if(row_exists && hard_del)
    {
        sqlite3_stmt* rt_stmt = NULL;
        if(sqlite3_prepare_v2(data->db,
                              "UPDATE messages SET reply_to = 0 WHERE reply_to = ? AND msg_num != ?;",
                              -1, &rt_stmt, NULL) != SQLITE_OK)
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
        sqlite3_bind_int64(rt_stmt, 1, (sqlite3_int64)__msg->msgno);
        sqlite3_bind_int64(rt_stmt, 2, (sqlite3_int64)__msg->msgno);
        int rt_rc = sqlite3_step(rt_stmt);
        sqlite3_finalize(rt_stmt);
        if(rt_rc != SQLITE_DONE)
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
    }

    int changed = 0;

    if(hard_del)
    {
        static const char* hard_sql = "DELETE FROM messages WHERE msg_num = ?;";
        if(!prepare_stmt(data->stmt_hard_del, hard_sql))
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
        sqlite3_bind_int64(data->stmt_hard_del, 1, (sqlite3_int64)__msg->msgno);
        int rc = sqlite3_step(data->stmt_hard_del);
        sqlite3_reset(data->stmt_hard_del);
        if(rc != SQLITE_DONE)
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
        changed = sqlite3_changes(data->db);
    }
    else
    {
        static const char* soft_sql =
            "UPDATE messages SET is_deleted = 1, attribute = (attribute | 2147483648), body = X'' "
            "WHERE msg_num = ? AND is_deleted = 0;";
        static const char* del_sf_sql =
            "DELETE FROM message_subfields WHERE msg_num = ?;";

        if(!prepare_stmt(data->stmt_soft_del, soft_sql))
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
        sqlite3_bind_int64(data->stmt_soft_del, 1, (sqlite3_int64)__msg->msgno);
        int rc = sqlite3_step(data->stmt_soft_del);
        sqlite3_reset(data->stmt_soft_del);
        if(rc != SQLITE_DONE)
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
        changed = sqlite3_changes(data->db);

        if(!prepare_stmt(data->stmt_del_subf, del_sf_sql))
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
        sqlite3_bind_int64(data->stmt_del_subf, 1, (sqlite3_int64)__msg->msgno);
        rc = sqlite3_step(data->stmt_del_subf);
        sqlite3_reset(data->stmt_del_subf);
        if(rc != SQLITE_DONE)
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
    }

    if(changed > 0)
    {
        const char* meta_upd = was_active
            ? "UPDATE area_meta "
              "SET active_msgs = MAX(0, active_msgs - 1), "
              "    mod_counter = mod_counter + 1 "
              "WHERE id = 1;"
            : "UPDATE area_meta "
              "SET mod_counter = mod_counter + 1 "
              "WHERE id = 1;";
        if(!exec_sql(data->db, meta_upd))
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
    }

    if(!commit_txn())
    {
        rollback_txn();
        GFTRK(0);
        return;
    }

    __msg->attr.del1();
    load_meta();
    data->cached_mod_counter = data->meta.mod_counter;

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::new_msgno(gmsg* __msg)
{
    GFTRK("Sq3Area::new_msgno");

    if(__msg != NULL)
    {
        if(data && (data->db != NULL) && load_meta())
        {
            __msg->msgno = (data->meta.max_msg_num < data->meta.base_msg_num)
                               ? data->meta.base_msg_num
                               : (data->meta.max_msg_num + 1);
        }
        else
        {
            __msg->msgno = 1;
        }
    }

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::update_timesread(gmsg* msg)
{
    GFTRK("Sq3Area::update_timesread");

    if(!data || (data->db == NULL) || (msg == NULL) || (msg->msgno == 0))
    {
        GFTRK(0);
        return;
    }

    static const char* sql =
        "UPDATE messages SET times_read = ? WHERE msg_num = ? AND is_deleted = 0;";

    if(!begin_txn())
    {
        GFTRK(0);
        return;
    }

    if(!prepare_stmt(data->stmt_upd_timesread, sql))
    {
        rollback_txn();
        GFTRK(0);
        return;
    }

    sqlite3_bind_int64(data->stmt_upd_timesread, 1, (sqlite3_int64)(uint32_t)msg->timesread);
    sqlite3_bind_int64(data->stmt_upd_timesread, 2, (sqlite3_int64)msg->msgno);

    int rc = sqlite3_step(data->stmt_upd_timesread);
    sqlite3_reset(data->stmt_upd_timesread);

    if(rc != SQLITE_DONE)
    {
        rollback_txn();
        GFTRK(0);
        return;
    }

    if(sqlite3_changes(data->db) > 0)
    {
        if(!exec_sql(data->db, "UPDATE area_meta SET mod_counter = mod_counter + 1 WHERE id = 1;"))
        {
            rollback_txn();
            GFTRK(0);
            return;
        }
    }

    if(!commit_txn())
    {
        rollback_txn();
        GFTRK(0);
        return;
    }

    load_meta();
    data->cached_mod_counter = data->meta.mod_counter;

    GFTRK(0);
}


//  ------------------------------------------------------------------

#else
struct sq3_disabled_tu_4;
#endif // defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

//  ------------------------------------------------------------------
