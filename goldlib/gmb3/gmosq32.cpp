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
//  SQLite3 (.sq3) msgbase implementation, scanning.
//  ------------------------------------------------------------------

#if defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

#include <vector>
#include <gdbgerr.h>
#include <gmemdbg.h>
#include <gdbgtrk.h>
#include <gstrall.h>
#include <gcrcall.h>
#include <gmosq3.h>


//  ------------------------------------------------------------------

namespace {

struct Sq3ScanRow
{
    uint32_t msg_num;
    uint32_t user_crc;
    uint32_t attribute;
};

} // namespace


//  ------------------------------------------------------------------

void Sq3Area::raw_scan(int __keep_index, int __scanpm)
{
    GFTRK("Sq3Area::raw_scan");

    int _was_open = isopen;
    if(!_was_open)
    {
        if(ispacked())
        {
            const char* newpath = Unpack(path());
            if(newpath == NULL)
                packed(false);
            set_real_path(newpath ? newpath : path());
        }
        isopen++;
        data_open();
        if(!open_area(false))
        {
            if(Msgn)
            {
                if(__keep_index)
                    Msgn->Reset();
                Msgn->SetCount(0);
            }
            if(__scanpm && PMrk)
                PMrk->ResetAll();
            lastread = 0;
            lastreadentry = 0;
            data_close();
            if(ispacked())
                CleanUnpacked(real_path());
            isopen--;
            GFTRK(0);
            return;
        }
    }
    else
    {
        if(!data || (data->db == NULL))
        {
            if(Msgn)
            {
                if(__keep_index)
                    Msgn->Reset();
                Msgn->SetCount(0);
            }
            if(__scanpm && PMrk)
                PMrk->ResetAll();
            lastread = 0;
            lastreadentry = 0;
            GFTRK(0);
            return;
        }

        load_meta();
        load_lastread();
    }

    static const char* sql =
        "SELECT msg_num, user_crc, times_read, attribute "
        "FROM messages WHERE is_deleted = 0 ORDER BY msg_num ASC;";

    std::vector<Sq3ScanRow> rows;
    if(prepare_stmt(data->stmt_list_active, sql))
    {
        if(data->meta.active_msgs > 0)
            rows.reserve(data->meta.active_msgs);

        int rc;
        while((rc = sqlite3_step(data->stmt_list_active)) == SQLITE_ROW)
        {
            Sq3ScanRow row;
            row.msg_num   = (uint32_t)sqlite3_column_int64(data->stmt_list_active, 0);
            row.user_crc  = (uint32_t)sqlite3_column_int64(data->stmt_list_active, 1);
            // column 2 is times_read (covered by idx_messages_active)
            row.attribute = (uint32_t)sqlite3_column_int64(data->stmt_list_active, 3);
            rows.push_back(row);
        }
        sqlite3_reset(data->stmt_list_active);
    }

    uint _active = 0;
    uint32_t _firstmsgno = 0;
    uint32_t _lastmsgno = 0;
    uint32_t _lastreadfound = 0;
    uint32_t _lastread = data->lastrec.lastread;
    uint _lastread_reln = 0;

    if(__keep_index && Msgn)
        Msgn->Resize((uint)rows.size());

    uint32_t* _msgndxptr = (__keep_index && Msgn) ? Msgn->tag : NULL;

    for(size_t i = 0; i < rows.size(); i++)
    {
        uint32_t _msgno = rows[i].msg_num;
        _active++;
        if(!_firstmsgno)
            _firstmsgno = _msgno;
        if(__keep_index && _msgndxptr)
            *_msgndxptr++ = _msgno;
        if((_msgno >= _lastread) && (_lastread_reln == 0))
        {
            _lastreadfound = _msgno;
            _lastread_reln = (uint)(_active - (_msgno != _lastread ? 1 : 0));
        }
        _lastmsgno = _msgno;
    }

    if(_active && (_lastreadfound != _lastread))
    {
        if(_lastread > _lastmsgno)
            _lastread_reln = _active;
        else if(_lastread < _firstmsgno)
            _lastread_reln = 0;
    }

    if(Msgn)
        Msgn->SetCount(_active);
    lastread = _lastread_reln;
    lastreadentry = _lastreadfound;

    if(__scanpm && PMrk)
    {
        PMrk->ResetAll();
        if(WideUsername && (WideUsernames > 0))
        {
            int umax = (WidePersonalmail & PM_ALLNAMES) ? WideUsernames : 1;
            std::vector<uint32_t> ucrc((size_t)umax);
            for(int uc = 0; uc < umax; uc++)
                ucrc[(size_t)uc] = sq3_crc32(WideUsername[uc] ? WideUsername[uc] : "");

            uint n = lastread + 1;
            uint cnt = (uint)rows.size();
            while(n <= cnt)
            {
                const Sq3ScanRow& row = rows[n - 1];
                if(!(row.attribute & (SQ3ATTR_READ | SQ3ATTR_DELETED)))
                {
                    for(int u = 0; u < umax; u++)
                    {
                        if(row.user_crc == ucrc[(size_t)u])
                        {
                            PMrk->Append(row.msg_num);
                            break;
                        }
                    }
                }
                n++;
            }
        }
    }

    data->cached_mod_counter = data->meta.mod_counter;

    if(WideDebug && WideLog)
    {
        WideLog->printf("- %s: t:%u, l:%u, fm:%u, hm:%u, lr:%u, pm:%i",
                        echoid(),
                        Msgn ? Msgn->Count() : _active,
                        lastread,
                        (unsigned)_firstmsgno,
                        (unsigned)_lastmsgno,
                        (unsigned)_lastread,
                        __scanpm && PMrk ? (int)PMrk->Count() : -1);
    }

    if(!_was_open)
    {
        raw_close();
        data_close();
        if(ispacked())
            CleanUnpacked(real_path());
        isopen--;
    }

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::scan()
{
    GFTRK("Sq3Area::scan");

    raw_scan(true);

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::scan_area()
{
    GFTRK("Sq3Area::scan_area");

    raw_scan(false);

    GFTRK(0);
}


//  ------------------------------------------------------------------

void Sq3Area::scan_area_pm()
{
    GFTRK("Sq3Area::scan_area_pm");

    raw_scan(true, true);
    if(Msgn)
        Msgn->Reset();

    GFTRK(0);
}


//  ------------------------------------------------------------------

#else
struct sq3_disabled_tu_2;
#endif // defined(GMB_SQLITE) && !defined(GMB_NOSQLITE)

//  ------------------------------------------------------------------
