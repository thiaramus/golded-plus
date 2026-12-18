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
//  SQLite3 (.sq3) msgbase implementation, load.
//  ------------------------------------------------------------------

#if defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>
#include <vector>
#include <gdbgerr.h>
#include <gmemdbg.h>
#include <gdbgtrk.h>
#include <gstrall.h>

#include <gmosq3.h>


//  ------------------------------------------------------------------

namespace {

static std::string sq3_col_blob_str(sqlite3_stmt* stmt, int col)
{
    if(sqlite3_column_type(stmt, col) == SQLITE_NULL)
        return std::string();

    int n = sqlite3_column_bytes(stmt, col);
    if(n <= 0)
        return std::string();

    const char* ptr = (const char*)sqlite3_column_blob(stmt, col);
    if(!ptr)
        return std::string();

    return std::string(ptr, (size_t)n);
}

static void sq3_append_wrapped(std::string& out, const char* prefix, const std::string& data, size_t maxlen)
{
    size_t pos = 0;
    size_t len = data.size();

    if(len == 0)
    {
        out += prefix;
        out += '\r';
        return;
    }

    while((len - pos) > maxlen)
    {
        size_t split = pos + maxlen;
        while((split > pos) && (data[split] != ' '))
            split--;

        if(split == pos)
        {
            // No space within maxlen: find next space or emit remainder
            split = pos + maxlen;
            while((split < len) && (data[split] != ' '))
                split++;
        }

        out += prefix;
        out.append(data, pos, split - pos);
        out += '\r';

        if(split < len && data[split] == ' ')
            pos = split + 1;
        else
            pos = split;
    }

    if(pos < len)
    {
        out += prefix;
        out.append(data, pos, len - pos);
        out += '\r';
    }
}

static void sq3_append_net_kludges(std::string& kludges, const gmsg* msg)
{
    char buf[128];
    if(msg->orig.net && msg->dest.net)
    {
        snprintf(buf, sizeof(buf), "\001INTL %u:%u/%u %u:%u/%u\r",
                 (unsigned)msg->dest.zone, (unsigned)msg->dest.net, (unsigned)msg->dest.node,
                 (unsigned)msg->orig.zone, (unsigned)msg->orig.net, (unsigned)msg->orig.node);
        kludges += buf;
    }
    if(msg->dest.point)
    {
        snprintf(buf, sizeof(buf), "\001TOPT %u\r", (unsigned)msg->dest.point);
        kludges += buf;
    }
    if(msg->orig.point)
    {
        snprintf(buf, sizeof(buf), "\001FMPT %u\r", (unsigned)msg->orig.point);
        kludges += buf;
    }
}

} // namespace


//  ------------------------------------------------------------------

int Sq3Area::load_message(int __mode, gmsg* __msg)
{
    GFTRK("Sq3Area::load_message");

    if(!data || (data->db == NULL) || (__msg == NULL) || (__msg->msgno == 0))
    {
        GFTRK(0);
        return false;
    }

    static const char* hdr_sql =
        "SELECT user_crc, revision, reserved_word, times_read, msgid_crc, "
        "       reply_crc, reply_to, reply_1st, reply_next, date_written, "
        "       date_received, date_processed, attribute, attribute2, "
        "       password_crc, cost, sender_name, receiver_name, subject, "
        "       orig_addr, dest_addr, length(body) "
        "FROM messages WHERE msg_num = ? AND is_deleted = 0;";

    static const char* msg_sql =
        "SELECT user_crc, revision, reserved_word, times_read, msgid_crc, "
        "       reply_crc, reply_to, reply_1st, reply_next, date_written, "
        "       date_received, date_processed, attribute, attribute2, "
        "       password_crc, cost, sender_name, receiver_name, subject, "
        "       orig_addr, dest_addr, body "
        "FROM messages WHERE msg_num = ? AND is_deleted = 0;";

    bool want_txt = (__mode & GMSG_TXT) != 0;
    sqlite3_stmt*& stmt = want_txt ? data->stmt_get_msg : data->stmt_get_hdr;
    const char* sql = want_txt ? msg_sql : hdr_sql;

    if(!prepare_stmt(stmt, sql))
    {
        GFTRK(0);
        return false;
    }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)__msg->msgno);

    if(sqlite3_step(stmt) != SQLITE_ROW)
    {
        sqlite3_reset(stmt);
        GFTRK(0);
        return false;
    }

    // Column 0: user_crc, 1: revision, 2: reserved_word
    __msg->timesread = (uint)(uint32_t)sqlite3_column_int64(stmt, 3);
    // Column 4: msgid_crc, 5: reply_crc
    __msg->link.reset();
    __msg->link.to_set((uint32_t)sqlite3_column_int64(stmt, 6));
    __msg->link.first_set((uint32_t)sqlite3_column_int64(stmt, 7));
    __msg->link.next_set((uint32_t)sqlite3_column_int64(stmt, 8));

    __msg->written  = (time32_t)(uint32_t)sqlite3_column_int64(stmt, 9);
    __msg->received = (time32_t)(uint32_t)sqlite3_column_int64(stmt, 10);
    __msg->arrived  = (time32_t)(uint32_t)sqlite3_column_int64(stmt, 11);

    uint32_t _attr = (uint32_t)sqlite3_column_int64(stmt, 12);
    // Column 13: attribute2, 14: password_crc
    __msg->cost = (uint)(uint32_t)sqlite3_column_int64(stmt, 15);

    __msg->attr.loc(_attr & SQ3ATTR_LOCAL);
    __msg->attr.trs(_attr & SQ3ATTR_INTRANSIT);
    __msg->attr.pvt(_attr & SQ3ATTR_PRIVATE);
    __msg->attr.rcv(_attr & SQ3ATTR_READ);
    __msg->attr.snt(_attr & SQ3ATTR_SENT);
    __msg->attr.k_s(_attr & SQ3ATTR_KILLSENT);
    __msg->attr.a_s(_attr & SQ3ATTR_ARCHIVESENT);
    __msg->attr.hld(_attr & SQ3ATTR_HOLD);
    __msg->attr.cra(_attr & SQ3ATTR_CRASH);
    __msg->attr.imm(_attr & SQ3ATTR_IMMEDIATE);
    __msg->attr.dir(_attr & SQ3ATTR_DIRECT);
    __msg->attr.zon(_attr & SQ3ATTR_GATE);
    __msg->attr.frq(_attr & SQ3ATTR_FILEREQUEST);
    __msg->attr.att(_attr & SQ3ATTR_FILEATTACH);
    __msg->attr.tfs(_attr & SQ3ATTR_TRUNCFILE);
    __msg->attr.kfs(_attr & SQ3ATTR_KILLFILE);
    __msg->attr.rrq(_attr & SQ3ATTR_RECEIPTREQ);
    __msg->attr.cfm(_attr & SQ3ATTR_CONFIRMREQ);
    __msg->attr.orp(_attr & SQ3ATTR_ORPHAN);
    __msg->attr.lok(_attr & SQ3ATTR_LOCKED);
    __msg->attr.del(_attr & SQ3ATTR_DELETED);

    if(isnet() || isecho())
        __msg->attr.uns(__msg->attr.loc() && !__msg->attr.snt());
    else
        __msg->attr.uns0();

    std::string sender   = sq3_col_blob_str(stmt, 16);
    std::string receiver = sq3_col_blob_str(stmt, 17);
    std::string subject  = sq3_col_blob_str(stmt, 18);
    std::string oaddr    = sq3_col_blob_str(stmt, 19);
    std::string daddr    = sq3_col_blob_str(stmt, 20);

    std::vector<char> body_buf;
    uint32_t body_len = 0;

    if(want_txt)
    {
        int n = sqlite3_column_bytes(stmt, 21);
        const char* bptr = (const char*)sqlite3_column_blob(stmt, 21);
        if((n > 0) && (bptr != NULL))
        {
            body_buf.assign(bptr, bptr + n);
            body_len = (uint32_t)n;
        }
    }
    else
    {
        body_len = (uint32_t)sqlite3_column_int64(stmt, 21);
    }

    sqlite3_reset(stmt);

    __msg->txtstart = 0;
    __msg->txtlength = (int32_t)body_len;

    __msg->by[0] = NUL;
    __msg->to[0] = NUL;
    __msg->re[0] = NUL;
    __msg->msgids[0] = NUL;
    __msg->replys[0] = NUL;
    __msg->pid[0] = NUL;
    __msg->odom[0] = NUL;
    __msg->ddom[0] = NUL;
    __msg->oorig.reset_fast();
    __msg->orig.reset_fast();
    __msg->odest.reset_fast();
    __msg->dest.reset_fast();
    __msg->msgid.reset_fast();

    if(!sender.empty())
        strxcpy(__msg->by, sender.c_str(), sizeof(__msg->by));
    if(!receiver.empty())
        strxcpy(__msg->to, receiver.c_str(), sizeof(__msg->to));
    if(!subject.empty())
        strxcpy(__msg->re, subject.c_str(), sizeof(__msg->re));

    bool got_oaddr = !oaddr.empty();
    bool got_daddr = !daddr.empty();
    if(got_oaddr)
    {
        __msg->oorig.set(oaddr.c_str(), __msg->odom);
        __msg->orig = __msg->oorig;
    }
    if(got_daddr)
    {
        __msg->odest.set(daddr.c_str(), __msg->ddom);
        __msg->dest = __msg->odest;
    }

    std::string kludges;
    std::string kludges2;

    static const char* sf_sql =
        "SELECT lo_id, hi_id, data FROM message_subfields "
        "WHERE msg_num = ? ORDER BY seq ASC;";

    if(!prepare_stmt(data->stmt_get_subf, sf_sql))
    {
        GFTRK(0);
        return false;
    }

    sqlite3_bind_int64(data->stmt_get_subf, 1, (sqlite3_int64)__msg->msgno);

    int rc;
    while((rc = sqlite3_step(data->stmt_get_subf)) == SQLITE_ROW)
    {
        uint32_t lo_id = (uint32_t)sqlite3_column_int64(data->stmt_get_subf, 0);
        std::string s = sq3_col_blob_str(data->stmt_get_subf, 2);

        switch(lo_id)
        {
        case SQ3SUB_OADDRESS:
            if(!got_oaddr && !s.empty())
            {
                got_oaddr = true;
                __msg->oorig.set(s.c_str(), __msg->odom);
                __msg->orig = __msg->oorig;
            }
            break;

        case SQ3SUB_DADDRESS:
            if(!got_daddr && !s.empty())
            {
                got_daddr = true;
                __msg->odest.set(s.c_str(), __msg->ddom);
                __msg->dest = __msg->odest;
            }
            break;

        case SQ3SUB_SENDERNAME:
            if(!__msg->by[0] && !s.empty())
                strxcpy(__msg->by, s.c_str(), sizeof(__msg->by));
            break;

        case SQ3SUB_RECEIVERNAME:
            if(!__msg->to[0] && !s.empty())
                strxcpy(__msg->to, s.c_str(), sizeof(__msg->to));
            break;

        case SQ3SUB_SUBJECT:
            if(!__msg->re[0] && !s.empty())
                strxcpy(__msg->re, s.c_str(), sizeof(__msg->re));
            break;

        case SQ3SUB_MSGID:
            kludges += "\001MSGID: ";
            kludges += s;
            kludges += '\r';
            strxcpy(__msg->msgids, s.c_str(), sizeof(__msg->msgids));
            __msg->msgid.reset_fast();
            if(atoi(__msg->msgids))
            {
                __msg->msgid.set(__msg->msgids, __msg->odom);
                if(__msg->msgid.net && (__msg->orig.net == 0))
                    __msg->orig = __msg->msgid;
            }
            break;

        case SQ3SUB_REPLYID:
            kludges += "\001REPLY: ";
            kludges += s;
            kludges += '\r';
            strxcpy(__msg->replys, s.c_str(), sizeof(__msg->replys));
            break;

        case SQ3SUB_PID:
            kludges += "\001PID: ";
            kludges += s;
            kludges += '\r';
            strxcpy(__msg->pid, s.c_str(), sizeof(__msg->pid));
            break;

        case SQ3SUB_TRACE:
            kludges2 += "\001Via ";
            kludges2 += s;
            kludges2 += '\r';
            break;

        case SQ3SUB_ENCLOSEDFILE:
            kludges += "\001ENCLFILE: ";
            kludges += s;
            kludges += '\r';
            break;

        case SQ3SUB_ENCLOSEDFILEWALIAS:
            kludges += "\001ENCLFILEWALIAS: ";
            kludges += s;
            kludges += '\r';
            break;

        case SQ3SUB_ENCLOSEDFREQ:
            kludges += "\001ENCLFREQ: ";
            kludges += s;
            kludges += '\r';
            break;

        case SQ3SUB_ENCLOSEDFILEWCARD:
            kludges += "\001ENCLFILEWCARD: ";
            kludges += s;
            kludges += '\r';
            break;

        case SQ3SUB_ENCLOSEDINDIRECFILE:
            kludges += "\001ENCLINDIRFILE: ";
            kludges += s;
            kludges += '\r';
            break;

        case SQ3SUB_EMBINDAT:
            break;

        case SQ3SUB_FTSKLUDGE:
        {
            const char* c = s.c_str();
            bool to_bottom = strnieql(c, "Via ", 4) ||
                             (strnieql(c, "Via", 3) && (s.size() == 3)) ||
                             strnieql(c, "Recd", 4) ||
                             strneql(c, "Forwarded", 9);
            std::string& dst = to_bottom ? kludges2 : kludges;
            dst += '\001';
            dst += s;
            dst += '\r';
            break;
        }

        case SQ3SUB_SEENBY2D:
            sq3_append_wrapped(kludges2, "SEEN-BY: ", s, 70);
            break;

        case SQ3SUB_PATH2D:
            sq3_append_wrapped(kludges2, "\001PATH: ", s, 72);
            break;

        case SQ3SUB_FLAGS:
            kludges += "\001FLAGS ";
            kludges += s;
            kludges += '\r';
            GetAttribstr(&__msg->attr, s.c_str());
            break;

        case SQ3SUB_TZUTCINFO:
            kludges += "\001TZUTC: ";
            kludges += s;
            kludges += '\r';
            break;
        }
    }

    sqlite3_reset(data->stmt_get_subf);

    if(rc != SQLITE_DONE)
    {
        GFTRK(0);
        return false;
    }

    if(isnet())
    {
        std::string net_kludges;
        sq3_append_net_kludges(net_kludges, __msg);
        if(!net_kludges.empty())
            kludges.insert(0, net_kludges);
    }

    static const char* rnext_sql =
        "SELECT is_deleted, reply_next FROM messages WHERE msg_num = ?;";

    // Hop link.next() across externally soft-deleted or missing siblings
    if(__msg->link.next())
    {
        int hops = 0;
        std::set<uint32_t> visited;
        visited.insert(__msg->msgno);
        uint32_t cur = __msg->link.next();
        uint32_t resolved = 0;
        while(cur && (hops < 4096))
        {
            if(!visited.insert(cur).second)
                break;
            hops++;

            if(!prepare_stmt(data->stmt_get_replynext, rnext_sql))
                break;

            sqlite3_bind_int64(data->stmt_get_replynext, 1, (sqlite3_int64)cur);
            int row_rc = sqlite3_step(data->stmt_get_replynext);
            int is_del = 1;
            uint32_t next_m = 0;
            if(row_rc == SQLITE_ROW)
            {
                is_del = sqlite3_column_int(data->stmt_get_replynext, 0);
                next_m = (uint32_t)sqlite3_column_int64(data->stmt_get_replynext, 1);
            }
            sqlite3_reset(data->stmt_get_replynext);

            if(row_rc != SQLITE_ROW)
                break;

            if(is_del == 0)
            {
                resolved = cur;
                break;
            }

            cur = next_m;
        }
        __msg->link.next_set(resolved);
    }

    // Get reply numbers in chain
    if(wide && wide->lookreplies && __msg->link.first())
    {
        int r = 0;
        int hops = 0;
        bool have_first = false;
        std::set<uint32_t> visited;
        visited.insert(__msg->msgno);
        uint32_t m = __msg->link.first();
        while(m && (hops < 4096))
        {
            if(!visited.insert(m).second)
                break;
            hops++;

            if(!prepare_stmt(data->stmt_get_replynext, rnext_sql))
                break;

            sqlite3_bind_int64(data->stmt_get_replynext, 1, (sqlite3_int64)m);
            int row_rc = sqlite3_step(data->stmt_get_replynext);
            int is_del = 1;
            uint32_t next_m = 0;
            if(row_rc == SQLITE_ROW)
            {
                is_del = sqlite3_column_int(data->stmt_get_replynext, 0);
                next_m = (uint32_t)sqlite3_column_int64(data->stmt_get_replynext, 1);
            }
            sqlite3_reset(data->stmt_get_replynext);

            if(row_rc != SQLITE_ROW)
                break;

            if(is_del == 0)
            {
                if(!have_first)
                {
                    __msg->link.first_set(m);
                    have_first = true;
                }
                else
                {
                    __msg->link.list_set(r++, m);
                }
            }

            m = next_m;
        }
        if(!have_first)
            __msg->link.first_set(0);
    }

    if(want_txt)
    {
        // Ensure body ends with CR when non-empty (matching JAM & smapi sq3)
        if(!body_buf.empty())
        {
            char& last_ch = body_buf[body_buf.size() - 1];
            if(last_ch == '\0')
                last_ch = '\r';
            else if(last_ch != '\r')
                body_buf.push_back('\r');
        }

        size_t total_len = kludges.size() + body_buf.size() + kludges2.size();
        throw_xrelease(__msg->txt);
        __msg->txt = (char*)throw_malloc(total_len + 1);

        char* dst = __msg->txt;
        if(!kludges.empty())
        {
            memcpy(dst, kludges.data(), kludges.size());
            dst += kludges.size();
        }
        if(!body_buf.empty())
        {
            memcpy(dst, body_buf.data(), body_buf.size());
            dst += body_buf.size();
        }
        if(!kludges2.empty())
        {
            memcpy(dst, kludges2.data(), kludges2.size());
            dst += kludges2.size();
        }
        *dst = NUL;
    }

    GFTRK(0);
    return true;
}


//  ------------------------------------------------------------------

int Sq3Area::load_hdr(gmsg* __msg)
{
    if(__msg == NULL)
    {
        if(WideLog)
            WideLog->printf("! Sq3Area::load_hdr() is called with NULL pointer.");
        return false;
    }
    GFTRK("Sq3Area::load_hdr");

    int res = load_message(GMSG_HDR, __msg);
    GFTRK(0);
    return res;
}


//  ------------------------------------------------------------------

int Sq3Area::load_msg(gmsg* __msg)
{
    if(__msg == NULL)
    {
        if(WideLog)
            WideLog->printf("! Sq3Area::load_msg() is called with NULL pointer.");
        return false;
    }
    GFTRK("Sq3Area::load_msg");

    int res = load_message(GMSG_HDRTXT, __msg);
    GFTRK(0);
    return res;
}


//  ------------------------------------------------------------------

#else
struct sq3_disabled_tu_3;
#endif // defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

//  ------------------------------------------------------------------
