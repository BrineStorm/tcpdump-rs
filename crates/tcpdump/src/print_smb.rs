// Copyright (C) Andrew Tridgell 1995-1999
//
// This software may be distributed either under the terms of the
// BSD-style license that accompanies tcpdump or the GNU GPL version 2
// or later

//! SMB, NetBIOS over TCP and UDP, NetBEUI and NetBIOS over IPX.
//! print-smb.c.
//!
//! The original builds this printer only with ENABLE_SMB, and the port
//! only with the feature `smb`. Positions are offsets in the slice that
//! the entry point was given, as in smbutil.rs.

#![deny(clippy::indexing_slicing)]

use crate::extract::{
    get_be_u16, get_be_u24, get_bytes, get_le_u16, get_le_u32, get_u8, tcheck_len,
};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::smbutil::{nt_errstr, smb_data_print, smb_errstr, smb_fdata, smb_reset};
use crate::util_print::{nd_print_trunc, tok2str};

/// The start of every SMB message.
const SMB_MAGIC: &[u8] = b"\xffSMB";

/// The command can be followed by another one in the same message.
const FLG_CHAIN: u32 = 1 << 0;

/// The printers of the commands that the formats do not describe.
#[derive(Debug, Clone, Copy)]
enum Handler {
    Negprot,
    Sesssetup,
    Lockingandx,
    Trans2,
    Trans,
    Findfirst,
    Qfsinfo,
}

/// A command with its name, flags, the formats of the words and the bytes
/// of requests and replies, and its own printer.
/// print-smb.c, struct smbfns.
#[derive(Debug)]
struct SmbFns {
    id: i32,
    name: &'static str,
    flags: u32,
    /// The words and the bytes of the request, then of the reply.
    formats: [Option<&'static str>; 4],
    handler: Option<Handler>,
}

impl SmbFns {
    const fn new(
        id: i32,
        name: &'static str,
        flags: u32,
        formats: [Option<&'static str>; 4],
        handler: Option<Handler>,
    ) -> Self {
        Self {
            id,
            name,
            flags,
            formats,
            handler,
        }
    }

    /// The formats of the words and the bytes for the direction.
    fn formats(&self, request: bool) -> (Option<&'static str>, Option<&'static str>) {
        let [req_f1, req_f2, rep_f1, rep_f2] = self.formats;
        if request {
            (req_f1, req_f2)
        } else {
            (rep_f1, rep_f2)
        }
    }
}

/// The name of a NetBEUI command and its formats for normal and verbose
/// output. print-smb.c, struct nbf_strings.
type NbfStrings = (
    Option<&'static str>,
    Option<&'static str>,
    Option<&'static str>,
);

/// The index of `id` in `list`, or 0 for the default first row.
/// print-smb.c, smbfind and smbfindint.
fn smbfind(id: i32, list: &[SmbFns]) -> usize {
    list.iter().position(|f| f.id == id).unwrap_or(0)
}

/// The bytes from `p1` to `p2`, or 0 when `p2` comes first.
/// netdissect.h, ND_BYTES_BETWEEN.
fn bytes_between(p1: usize, p2: usize) -> u32 {
    u32::try_from(p2.saturating_sub(p1)).unwrap_or(u32::MAX)
}

/// Whether the SMB magic is at `pos`.
fn is_smb(bp: &[u8], pos: usize) -> bool {
    get_bytes(bp, pos, 4).is_ok_and(|magic| magic == SMB_MAGIC)
}

fn request_text(ndo: &Netdissect) -> &'static str {
    if ndo.smb.request { "REQUEST" } else { "REPLY" }
}

/// print-smb.c, trans2_findfirst.
fn trans2_findfirst(
    ndo: &mut Netdissect,
    bp: &[u8],
    param: usize,
    data: usize,
    pcnt: u32,
    dcnt: u32,
) -> PrintResult {
    let fmt = if ndo.smb.request {
        "Attribute=[A]\nSearchCount=[u]\nFlags=[w]\nLevel=[uP4]\nFile=[S]\n"
    } else {
        "Handle=[w]\nCount=[u]\nEOS=[w]\nEoffset=[u]\nLastNameOfs=[w]\n"
    };
    let unicodestr = ndo.smb.unicodestr;
    smb_fdata(ndo, bp, param, fmt, param + pcnt as usize, unicodestr)?;
    if dcnt != 0 {
        nd_print!(ndo, "data:\n")?;
        smb_data_print(ndo, bp, data, dcnt)?;
    }
    Ok(())
}

/// The level of a reply comes from the request before it.
/// print-smb.c, trans2_qfsinfo.
fn trans2_qfsinfo(
    ndo: &mut Netdissect,
    bp: &[u8],
    param: usize,
    data: usize,
    pcnt: u32,
    dcnt: u32,
) -> PrintResult {
    let unicodestr = ndo.smb.unicodestr;
    if ndo.smb.request {
        ndo.smb.qfsinfo_level = u32::from(get_le_u16(bp, param)?);
        let fmt = "InfoLevel=[u]\n";
        smb_fdata(ndo, bp, param, fmt, param + pcnt as usize, unicodestr)?;
    } else {
        let fmt = match ndo.smb.qfsinfo_level {
            1 => "idFileSystem=[W]\nSectorUnit=[U]\nUnit=[U]\nAvail=[U]\nSectorSize=[u]\n",
            2 => "CreationTime=[T2]VolNameLength=[lb]\nVolumeLabel=[c]\n",
            0x105 => "Capabilities=[W]\nMaxFileLen=[U]\nVolNameLen=[lU]\nVolume=[C]\n",
            _ => "UnknownLevel\n",
        };
        smb_fdata(ndo, bp, data, fmt, data + dcnt as usize, unicodestr)?;
    }
    if dcnt != 0 {
        nd_print!(ndo, "data:\n")?;
        smb_data_print(ndo, bp, data, dcnt)?;
    }
    Ok(())
}

/// The subcommand of a reply comes from the request before it.
/// print-smb.c, print_trans2.
fn print_trans2(
    ndo: &mut Netdissect,
    bp: &[u8],
    words: usize,
    dat: usize,
    buf: usize,
    maxbuf: usize,
) -> PrintResult {
    let w = words + 1;
    let field = |n: usize| get_le_u16(bp, w + n * 2).map(u32::from);
    if tcheck_len(bp, words, 1).is_err() {
        return nd_print_trunc(ndo);
    }
    let (pcnt, param, dcnt, data);
    if ndo.smb.request {
        if tcheck_len(bp, w + 14 * 2, 2).is_err() {
            return nd_print_trunc(ndo);
        }
        pcnt = field(9)?;
        param = buf + field(10)? as usize;
        dcnt = field(11)?;
        data = buf + field(12)? as usize;
        ndo.smb.trans2_fn = smbfind(field(14)? as i32, TRANS2_FNS);
    } else {
        if get_u8(bp, words)? == 0 {
            let name = TRANS2_FNS.get(ndo.smb.trans2_fn).map_or("", |f| f.name);
            nd_print!(ndo, "{name}\n")?;
            nd_print!(ndo, "Trans2Interim\n")?;
            return Ok(());
        }
        if tcheck_len(bp, w + 7 * 2, 2).is_err() {
            return nd_print_trunc(ndo);
        }
        pcnt = field(3)?;
        param = buf + field(4)? as usize;
        dcnt = field(6)?;
        data = buf + field(7)? as usize;
    }
    let Some(fns) = TRANS2_FNS.get(ndo.smb.trans2_fn) else {
        return Ok(());
    };
    nd_print!(ndo, "{} param_length={pcnt} data_length={dcnt}\n", fns.name)?;
    let unicodestr = ndo.smb.unicodestr;
    if ndo.smb.request {
        if get_u8(bp, words)? == 8 {
            let fmt = "Trans2Secondary\nTotParam=[u]\nTotData=[u]\nParamCnt=[u]\nParamOff=[u]\nParamDisp=[u]\nDataCnt=[u]\nDataOff=[u]\nDataDisp=[u]\nHandle=[u]\n";
            smb_fdata(ndo, bp, w, fmt, maxbuf, unicodestr)?;
            return Ok(());
        }
        let fmt = "TotParam=[u]\nTotData=[u]\nMaxParam=[u]\nMaxData=[u]\nMaxSetup=[b][P1]\nFlags=[w]\nTimeOut=[D]\nRes1=[w]\nParamCnt=[u]\nParamOff=[u]\nDataCnt=[u]\nDataOff=[u]\nSetupCnt=[b][P1]\n";
        smb_fdata(ndo, bp, w, fmt, w + 14 * 2, unicodestr)?;
    } else {
        let fmt = "TotParam=[u]\nTotData=[u]\nRes1=[w]\nParamCnt=[u]\nParamOff=[u]\nParamDisp[u]\nDataCnt=[u]\nDataOff=[u]\nDataDisp=[u]\nSetupCnt=[b][P1]\n";
        smb_fdata(ndo, bp, w, fmt, w + 10 * 2, unicodestr)?;
    }
    let (f1, f2) = fns.formats(ndo.smb.request);
    let bcc = get_le_u16(bp, dat)?;
    nd_print!(ndo, "smb_bcc={bcc}\n")?;
    match fns.handler {
        Some(Handler::Findfirst) => trans2_findfirst(ndo, bp, param, data, pcnt, dcnt),
        Some(Handler::Qfsinfo) => trans2_qfsinfo(ndo, bp, param, data, pcnt, dcnt),
        _ => {
            let f1 = f1.unwrap_or("Parameters=\n");
            smb_fdata(ndo, bp, param, f1, param + pcnt as usize, unicodestr)?;
            let f2 = f2.unwrap_or("Data=\n");
            smb_fdata(ndo, bp, data, f2, data + dcnt as usize, unicodestr)?;
            Ok(())
        }
    }
}

/// print-smb.c, print_browse.
fn print_browse(
    ndo: &mut Netdissect,
    bp: &[u8],
    param: usize,
    paramlen: u32,
    data: usize,
    datalen: u32,
) -> PrintResult {
    let maxbuf = data + datalen as usize;
    let unicodestr = ndo.smb.unicodestr;
    let command = get_u8(bp, data)?;
    let fmt = "BROWSE PACKET\n|Param ";
    smb_fdata(ndo, bp, param, fmt, param + paramlen as usize, unicodestr)?;
    let fmt = match command {
        0xf => {
            "BROWSE PACKET:\nType=[B] (LocalMasterAnnouncement)\nUpdateCount=[w]\nRes1=[B]\nAnnounceInterval=[u]\nName=[n2]\nMajorVersion=[B]\nMinorVersion=[B]\nServerType=[W]\nElectionVersion=[w]\nBrowserConstant=[w]\n"
        }
        0x1 => {
            "BROWSE PACKET:\nType=[B] (HostAnnouncement)\nUpdateCount=[w]\nRes1=[B]\nAnnounceInterval=[u]\nName=[n2]\nMajorVersion=[B]\nMinorVersion=[B]\nServerType=[W]\nElectionVersion=[w]\nBrowserConstant=[w]\n"
        }
        0x2 => "BROWSE PACKET:\nType=[B] (AnnouncementRequest)\nFlags=[B]\nReplySystemName=[S]\n",
        0xc => {
            "BROWSE PACKET:\nType=[B] (WorkgroupAnnouncement)\nUpdateCount=[w]\nRes1=[B]\nAnnounceInterval=[u]\nName=[n2]\nMajorVersion=[B]\nMinorVersion=[B]\nServerType=[W]\nCommentPointer=[W]\nServerName=[S]\n"
        }
        0x8 => {
            "BROWSE PACKET:\nType=[B] (ElectionFrame)\nElectionVersion=[B]\nOSSummary=[W]\nUptime=[(W, W)]\nServerName=[S]\n"
        }
        0xb => "BROWSE PACKET:\nType=[B] (BecomeBackupBrowser)\nName=[S]\n",
        0x9 => "BROWSE PACKET:\nType=[B] (GetBackupList)\nListCount?=[B]\nToken=[W]\n",
        0xa => {
            "BROWSE PACKET:\nType=[B] (BackupListResponse)\nServerCount?=[B]\nToken=[W]\n*Name=[S]\n"
        }
        0xd => "BROWSE PACKET:\nType=[B] (MasterAnnouncement)\nMasterName=[S]\n",
        0xe => "BROWSE PACKET:\nType=[B] (ResetBrowser)\nOptions=[B]\n",
        _ => "Unknown Browser Frame ",
    };
    smb_fdata(ndo, bp, data, fmt, maxbuf, unicodestr)?;
    Ok(())
}

/// print-smb.c, print_ipc.
fn print_ipc(
    ndo: &mut Netdissect,
    bp: &[u8],
    param: usize,
    paramlen: u32,
    data: usize,
    datalen: u32,
) -> PrintResult {
    let unicodestr = ndo.smb.unicodestr;
    if paramlen != 0 {
        let fmt = "Command=[w]\nStr1=[S]\nStr2=[S]\n";
        smb_fdata(ndo, bp, param, fmt, param + paramlen as usize, unicodestr)?;
    }
    if datalen != 0 {
        smb_fdata(ndo, bp, data, "IPC ", data + datalen as usize, unicodestr)?;
    }
    Ok(())
}

/// print-smb.c, print_trans.
fn print_trans(
    ndo: &mut Netdissect,
    bp: &[u8],
    words: usize,
    data1: usize,
    buf: usize,
    maxbuf: usize,
) -> PrintResult {
    const MAILSLOT_BROWSE_STR: &[u8] = b"\\MAILSLOT\\BROWSE\0";
    const PIPE_LANMAN_STR: &[u8] = b"\\PIPE\\LANMAN\0";
    let w = words + 1;
    let field = |n: usize| get_le_u16(bp, w + n * 2).map(u32::from);
    let (paramlen, param, datalen, data, f1, f2);
    if ndo.smb.request {
        if tcheck_len(bp, w + 12 * 2, 2).is_err() {
            return nd_print_trunc(ndo);
        }
        paramlen = field(9)?;
        param = buf + field(10)? as usize;
        datalen = field(11)?;
        data = buf + field(12)? as usize;
        f1 = "TotParamCnt=[u]\nTotDataCnt=[u]\nMaxParmCnt=[u]\nMaxDataCnt=[u]\nMaxSCnt=[u]\nTransFlags=[w]\nRes1=[w]\nRes2=[w]\nRes3=[w]\nParamCnt=[u]\nParamOff=[u]\nDataCnt=[u]\nDataOff=[u]\nSUCnt=[u]\n";
        f2 = "|Name=[S]\n";
    } else {
        if tcheck_len(bp, w + 7 * 2, 2).is_err() {
            return nd_print_trunc(ndo);
        }
        paramlen = field(3)?;
        param = buf + field(4)? as usize;
        datalen = field(6)?;
        data = buf + field(7)? as usize;
        f1 = "TotParamCnt=[u]\nTotDataCnt=[u]\nRes1=[u]\nParamCnt=[u]\nParamOff=[u]\nRes2=[u]\nDataCnt=[u]\nDataOff=[u]\nRes3=[u]\nLsetup=[u]\n";
        f2 = "|Unknown ";
    }
    let (f3, f4) = ("|Param ", "|Data ");
    let unicodestr = ndo.smb.unicodestr;
    let maxwords = (w + 2 * usize::from(get_u8(bp, words)?)).min(maxbuf);
    smb_fdata(ndo, bp, w, f1, maxwords, unicodestr)?;
    let bcc = get_le_u16(bp, data1)?;
    nd_print!(ndo, "smb_bcc={bcc}\n")?;
    if bcc > 0 {
        // The lengths may add up to more than the message.
        let end = maxbuf.saturating_sub((paramlen + datalen) as usize);
        smb_fdata(ndo, bp, data1 + 2, f2, end, unicodestr)?;
        // The original checks that the longer name is there before it
        // compares the name with either.
        let Ok(name) = get_bytes(bp, data1 + 2, MAILSLOT_BROWSE_STR.len()) else {
            return nd_print_trunc(ndo);
        };
        if name == MAILSLOT_BROWSE_STR {
            return print_browse(ndo, bp, param, paramlen, data, datalen);
        }
        if name.get(..PIPE_LANMAN_STR.len()) == Some(PIPE_LANMAN_STR) {
            return print_ipc(ndo, bp, param, paramlen, data, datalen);
        }
        if paramlen != 0 {
            let end = (param + paramlen as usize).min(maxbuf);
            smb_fdata(ndo, bp, param, f3, end, unicodestr)?;
        }
        if datalen != 0 {
            let end = (data + datalen as usize).min(maxbuf);
            smb_fdata(ndo, bp, data, f4, end, unicodestr)?;
        }
    }
    Ok(())
}

/// The words of a command, by the format `f1` or as a dump.
fn print_words(
    ndo: &mut Netdissect,
    bp: &[u8],
    words: usize,
    f1: Option<&str>,
    maxbuf: usize,
) -> Result<u32, crate::netdissect::Stop> {
    let wct = u32::from(get_u8(bp, words)?);
    let unicodestr = ndo.smb.unicodestr;
    match f1 {
        Some(f1) => {
            let end = (words + 1 + wct as usize * 2).min(maxbuf);
            smb_fdata(ndo, bp, words + 1, f1, end, unicodestr)?;
        }
        None => {
            let len = (wct * 2).min(bytes_between(words + 1, maxbuf));
            smb_data_print(ndo, bp, words + 1, len)?;
        }
    }
    Ok(wct)
}

/// The count of the bytes of a command, and the bytes by the format `f2`
/// or as a dump. The tail of print_negprot, print_sesssetup and
/// print_lockingandx.
fn print_bytes(
    ndo: &mut Netdissect,
    bp: &[u8],
    data: usize,
    f2: Option<&str>,
    maxbuf: usize,
) -> PrintResult {
    let bcc = get_le_u16(bp, data)?;
    nd_print!(ndo, "smb_bcc={bcc}\n")?;
    if bcc > 0 {
        let len = get_le_u16(bp, data)?;
        match f2 {
            Some(f2) => {
                let end = (data + 2 + usize::from(len)).min(maxbuf);
                let unicodestr = ndo.smb.unicodestr;
                smb_fdata(ndo, bp, data + 2, f2, end, unicodestr)?;
            }
            None => {
                let len = u32::from(len).min(bytes_between(data + 2, maxbuf));
                smb_data_print(ndo, bp, data + 2, len)?;
            }
        }
    }
    Ok(())
}

/// print-smb.c, print_negprot.
fn print_negprot(
    ndo: &mut Netdissect,
    bp: &[u8],
    words: usize,
    data: usize,
    maxbuf: usize,
) -> PrintResult {
    let wct = get_u8(bp, words)?;
    let (f1, f2) = if ndo.smb.request {
        (None, Some("*|Dialect=[Y]\n"))
    } else {
        let f1 = match wct {
            1 => Some("Core Protocol\nDialectIndex=[u]"),
            17 => Some(
                "NT1 Protocol\nDialectIndex=[u]\nSecMode=[B]\nMaxMux=[u]\nNumVcs=[u]\nMaxBuffer=[U]\nRawSize=[U]\nSessionKey=[W]\nCapabilities=[W]\nServerTime=[T3]TimeZone=[u]\nCryptKey=",
            ),
            13 => Some(
                "Coreplus/Lanman1/Lanman2 Protocol\nDialectIndex=[u]\nSecMode=[w]\nMaxXMit=[u]\nMaxMux=[u]\nMaxVcs=[u]\nBlkMode=[w]\nSessionKey=[W]\nServerTime=[T1]TimeZone=[u]\nRes=[W]\nCryptKey=",
            ),
            _ => None,
        };
        (f1, None)
    };
    print_words(ndo, bp, words, f1, maxbuf)?;
    print_bytes(ndo, bp, data, f2, maxbuf)
}

/// print-smb.c, print_sesssetup.
fn print_sesssetup(
    ndo: &mut Netdissect,
    bp: &[u8],
    words: usize,
    data: usize,
    maxbuf: usize,
) -> PrintResult {
    let wct = get_u8(bp, words)?;
    let (f1, f2) = if ndo.smb.request {
        let f1 = if wct == 10 {
            "Com2=[w]\nOff2=[u]\nBufSize=[u]\nMpxMax=[u]\nVcNum=[u]\nSessionKey=[W]\nPassLen=[u]\nCryptLen=[u]\nCryptOff=[u]\nPass&Name=\n"
        } else {
            "Com2=[B]\nRes1=[B]\nOff2=[u]\nMaxBuffer=[u]\nMaxMpx=[u]\nVcNumber=[u]\nSessionKey=[W]\nCaseInsensitivePasswordLength=[u]\nCaseSensitivePasswordLength=[u]\nRes=[W]\nCapabilities=[W]\nPass1&Pass2&Account&Domain&OS&LanMan=\n"
        };
        (Some(f1), None)
    } else if wct == 3 {
        (Some("Com2=[w]\nOff2=[u]\nAction=[w]\n"), None)
    } else if wct == 13 {
        (
            Some("Com2=[B]\nRes=[B]\nOff2=[u]\nAction=[w]\n"),
            Some("NativeOS=[S]\nNativeLanMan=[S]\nPrimaryDomain=[S]\n"),
        )
    } else {
        (None, None)
    };
    print_words(ndo, bp, words, f1, maxbuf)?;
    print_bytes(ndo, bp, data, f2, maxbuf)
}

/// print-smb.c, print_lockingandx.
fn print_lockingandx(
    ndo: &mut Netdissect,
    bp: &[u8],
    words: usize,
    data: usize,
    maxbuf: usize,
) -> PrintResult {
    let wct = get_u8(bp, words)?;
    let (f1, f2) = if ndo.smb.request {
        let f1 = "Com2=[w]\nOff2=[u]\nHandle=[u]\nLockType=[w]\nTimeOut=[D]\nUnlockCount=[u]\nLockCount=[u]\n";
        // The large files of the lock type have 64-bit ranges.
        let f2 = if get_u8(bp, words + 7)? & 0x10 != 0 {
            "*Process=[u]\n[P2]Offset=[M]\nLength=[M]\n"
        } else {
            "*Process=[u]\nOffset=[D]\nLength=[U]\n"
        };
        (f1, Some(f2))
    } else {
        ("Com2=[w]\nOff2=[u]\n", None)
    };
    let maxwords = (words + 1 + usize::from(wct) * 2).min(maxbuf);
    if wct != 0 {
        let unicodestr = ndo.smb.unicodestr;
        smb_fdata(ndo, bp, words + 1, f1, maxwords, unicodestr)?;
    }
    print_bytes(ndo, bp, data, f2, maxbuf)
}

/// Prints an SMB message from `buf` to `maxbuf`, and the commands chained
/// after the first. print-smb.c, print_smb.
fn print_smb(ndo: &mut Netdissect, bp: &[u8], buf: usize, maxbuf: usize) -> PrintResult {
    const FMT_SMBHEADER: &str = "[P4]SMB Command   =  [B]\nError class   =  [BP1]\nError code    =  [u]\nFlags1        =  [B]\nFlags2        =  [B][P13]\nTree ID       =  [u]\nProc ID       =  [u]\nUID           =  [u]\nMID           =  [u]\nWord Count    =  [b]\n";
    ndo.protocol = "smb";
    ndo.smb.request = get_u8(bp, buf + 9)? & 0x80 == 0;
    ndo.smb.startbuf = buf;
    let command = get_u8(bp, buf + 4)?;
    let Some(mut fns) = SMB_FNS.get(smbfind(i32::from(command), SMB_FNS)) else {
        return Ok(());
    };
    if ndo.vflag > 1 {
        nd_print!(ndo, "\n")?;
    }
    nd_print!(ndo, "SMB PACKET: {} ({})", fns.name, request_text(ndo))?;
    if ndo.vflag < 2 {
        return Ok(());
    }
    nd_print!(ndo, "\n")?;
    let flags2 = get_le_u16(bp, buf + 10)?;
    let unicodestr = flags2 & 0x8000 != 0;
    ndo.smb.unicodestr = unicodestr;
    let nterrcodes = flags2 & 0x4000 != 0;

    smb_fdata(ndo, bp, buf, FMT_SMBHEADER, buf + 33, unicodestr)?;
    if nterrcodes {
        let nterror = get_le_u32(bp, buf + 5)?;
        if nterror != 0 {
            nd_print!(ndo, "NTError = {}\n", nt_errstr(nterror))?;
        }
    } else {
        let class = get_u8(bp, buf + 5)?;
        if class != 0 {
            let code = get_le_u16(bp, buf + 7)?;
            let text = smb_errstr(i32::from(class), i32::from(code));
            nd_print!(ndo, "SMBError = {text}\n")?;
        }
    }

    let mut smboffset = 32u32;
    loop {
        let words = buf + smboffset as usize;
        let wct = usize::from(get_u8(bp, words)?);
        let data = words + 1 + wct * 2;
        let maxwords = data.min(maxbuf);
        let (f1, f2) = fns.formats(ndo.smb.request);
        smb_reset(ndo);
        match fns.handler {
            Some(Handler::Negprot) => print_negprot(ndo, bp, words, data, maxbuf)?,
            Some(Handler::Sesssetup) => print_sesssetup(ndo, bp, words, data, maxbuf)?,
            Some(Handler::Lockingandx) => print_lockingandx(ndo, bp, words, data, maxbuf)?,
            Some(Handler::Trans2) => print_trans2(ndo, bp, words, data, buf, maxbuf)?,
            Some(Handler::Trans) => print_trans(ndo, bp, words, data, buf, maxbuf)?,
            // Only the table of TRANS2 subcommands names these.
            Some(Handler::Findfirst | Handler::Qfsinfo) => {}
            None => {
                if wct != 0 {
                    if let Some(f1) = f1 {
                        smb_fdata(ndo, bp, words + 1, f1, data, unicodestr)?;
                    } else {
                        let mut i = 0;
                        while words + 1 + 2 * i < maxwords {
                            let v = get_le_u16(bp, words + 1 + 2 * i)?;
                            nd_print!(ndo, "smb_vwv[{i}]={v} (0x{v:X})\n")?;
                            i += 1;
                        }
                    }
                }
                let bcc = get_le_u16(bp, data)?;
                nd_print!(ndo, "smb_bcc={bcc}\n")?;
                if let Some(f2) = f2 {
                    if bcc > 0 {
                        let end = data + 2 + usize::from(bcc);
                        smb_fdata(ndo, bp, data + 2, f2, end, unicodestr)?;
                    }
                } else if bcc > 0 {
                    nd_print!(ndo, "smb_buf[]=\n")?;
                    let len = u32::from(bcc).min(bytes_between(data + 2, maxbuf));
                    smb_data_print(ndo, bp, data + 2, len)?;
                }
            }
        }
        if fns.flags & FLG_CHAIN == 0 || wct == 0 {
            break;
        }
        let command = get_u8(bp, words + 1)?;
        if command == 0xff {
            break;
        }
        let newsmboffset = u32::from(get_le_u16(bp, words + 3)?);
        let Some(next) = SMB_FNS.get(smbfind(i32::from(command), SMB_FNS)) else {
            break;
        };
        fns = next;
        let request = request_text(ndo);
        nd_print!(ndo, "\nSMB PACKET: {} ({request}) (CHAINED)\n", fns.name)?;
        if newsmboffset <= smboffset {
            nd_print!(ndo, "Bad andX offset: {newsmboffset} <= {smboffset}\n")?;
            break;
        }
        smboffset = newsmboffset;
    }
    Ok(())
}

/// The text of the reason of a session reject.
fn reject_reason(ecode: u8) -> String {
    match ecode {
        0x80 => "Not listening on called name".to_owned(),
        0x81 => "Not listening for calling name".to_owned(),
        0x82 => "Called name not present".to_owned(),
        0x83 => "Called name present, but insufficient resources".to_owned(),
        _ => format!("Unspecified error 0x{ecode:X}"),
    }
}

/// NetBIOS sessions over TCP, port 139. print-smb.c, nbt_tcp_print.
pub fn nbt_tcp_print(ndo: &mut Netdissect, bp: &[u8], mut length: u32) -> PrintResult {
    ndo.protocol = "nbt_tcp";
    let mut caplen = u32::try_from(bp.len()).unwrap_or(u32::MAX);
    if length < 4 || caplen < 4 {
        return nd_print_trunc(ndo);
    }
    let maxbuf = caplen as usize;
    let kind = get_u8(bp, 0)?;
    let nbt_len = u32::from(get_be_u16(bp, 2)?);
    length -= 4;
    caplen -= 4;
    ndo.smb.startbuf = 0;

    if ndo.vflag < 2 {
        nd_print!(ndo, " NBT Session Packet: ")?;
        match kind {
            0x00 => nd_print!(ndo, "Session Message")?,
            0x81 => nd_print!(ndo, "Session Request")?,
            0x82 => nd_print!(ndo, "Session Granted")?,
            0x83 => {
                if nbt_len < 4 || length < 4 || caplen < 4 {
                    return nd_print_trunc(ndo);
                }
                let ecode = get_u8(bp, 4)?;
                nd_print!(ndo, "Session Reject, {}", reject_reason(ecode))?;
            }
            0x85 => nd_print!(ndo, "Session Keepalive")?,
            _ => {
                smb_fdata(ndo, bp, 0, "Unknown packet type [rB]", maxbuf, false)?;
            }
        }
        return Ok(());
    }

    nd_print!(ndo, "\n>>> NBT Session Packet\n")?;
    match kind {
        0x00 => {
            let fmt = "[P1]NBT Session Message\nFlags=[B]\nLength=[ru]\n";
            let Some(data) = smb_fdata(ndo, bp, 0, fmt, 4, false)? else {
                return Ok(());
            };
            if nbt_len >= 4 && caplen >= 4 && is_smb(bp, data) {
                if nbt_len > caplen {
                    if nbt_len > length {
                        nd_print!(ndo, "WARNING: Packet is continued in later TCP segments\n")?;
                    } else {
                        let more = nbt_len - caplen;
                        nd_print!(
                            ndo,
                            "WARNING: Short packet. Try increasing the snap length by {more}\n"
                        )?;
                    }
                }
                print_smb(ndo, bp, data, maxbuf.min(data + nbt_len as usize))?;
            } else {
                nd_print!(ndo, "Session packet:(raw data or continuation?)\n")?;
            }
        }
        0x81 => {
            let fmt =
                "[P1]NBT Session Request\nFlags=[B]\nLength=[ru]\nDestination=[n1]\nSource=[n1]\n";
            smb_fdata(ndo, bp, 0, fmt, maxbuf, false)?;
        }
        0x82 => {
            let fmt = "[P1]NBT Session Granted\nFlags=[B]\nLength=[ru]\n";
            smb_fdata(ndo, bp, 0, fmt, maxbuf, false)?;
        }
        0x83 => {
            let fmt = "[P1]NBT SessionReject\nFlags=[B]\nLength=[ru]\nReason=[B]\n";
            if smb_fdata(ndo, bp, 0, fmt, maxbuf, false)?.is_some() && nbt_len >= 1 && caplen >= 1 {
                let ecode = get_u8(bp, 4)?;
                nd_print!(ndo, "{}\n", reject_reason(ecode))?;
            }
        }
        0x85 => {
            let fmt = "[P1]NBT Session Keepalive\nFlags=[B]\nLength=[ru]\n";
            smb_fdata(ndo, bp, 0, fmt, maxbuf, false)?;
        }
        _ => {
            let fmt = "NBT - Unknown packet type\nType=[B]\n";
            smb_fdata(ndo, bp, 0, fmt, maxbuf, false)?;
        }
    }
    Ok(())
}

/// The flags of a name in a NetBIOS name status reply.
fn print_name_flags(ndo: &mut Netdissect, flags: u8) -> PrintResult {
    if flags & 0x80 != 0 {
        nd_print!(ndo, "<GROUP> ")?;
    }
    let node = match flags & 0x60 {
        0x00 => "B ",
        0x20 => "P ",
        0x40 => "M ",
        _ => "_ ",
    };
    nd_print!(ndo, "{node}")?;
    for (bit, name) in [
        (0x10, "<DEREGISTERING> "),
        (0x08, "<CONFLICT> "),
        (0x04, "<ACTIVE> "),
        (0x02, "<PERMANENT> "),
    ] {
        if flags & bit != 0 {
            nd_print!(ndo, "{name}")?;
        }
    }
    nd_print!(ndo, "\n")
}

/// The NetBIOS name service, UDP port 137. print-smb.c, nbt_udp137_print.
pub fn nbt_udp137_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    // The end is the length of the datagram, and reads past the captured
    // bytes stop the printer.
    let maxbuf = length as usize;
    ndo.protocol = "nbt_udp137";
    let name_trn_id = get_be_u16(bp, 0)?;
    let flags = get_u8(bp, 2)?;
    let response = flags >> 7 != 0;
    let opcode = u32::from((flags >> 3) & 0xf);
    let nm_flags = (u32::from(flags & 0x7) << 4) + u32::from(get_u8(bp, 3)? >> 4);
    let rcode = get_u8(bp, 3)? & 0xf;
    let qdcount = u32::from(get_be_u16(bp, 4)?);
    let ancount = u32::from(get_be_u16(bp, 6)?);
    let nscount = u32::from(get_be_u16(bp, 8)?);
    let arcount = u32::from(get_be_u16(bp, 10)?);
    ndo.smb.startbuf = 0;
    if maxbuf == 0 {
        return Ok(());
    }

    if ndo.vflag > 1 {
        nd_print!(ndo, "\n>>> ")?;
    }
    let op = tok2str(OPCODE_STR, opcode).unwrap_or("OPUNKNOWN");
    nd_print!(ndo, "NBT UDP PACKET(137): {op}")?;
    if response {
        nd_print!(
            ndo,
            "; {}",
            if rcode != 0 { "NEGATIVE" } else { "POSITIVE" }
        )?;
    }
    let direction = if response { "RESPONSE" } else { "REQUEST" };
    let cast = if nm_flags & 1 != 0 {
        "BROADCAST"
    } else {
        "UNICAST"
    };
    nd_print!(ndo, "; {direction}; {cast}")?;
    if ndo.vflag < 2 {
        return Ok(());
    }

    nd_print!(
        ndo,
        "\nTrnID=0x{name_trn_id:X}\nOpCode={opcode}\nNmFlags=0x{nm_flags:X}\nRcode={rcode}\nQueryCount={qdcount}\nAnswerCount={ancount}\nAuthorityCount={nscount}\nAddressRecCount={arcount}\n"
    )?;
    let mut p = 12;
    let total = ancount + nscount + arcount;
    if qdcount > 100 || total > 100 {
        return nd_print!(ndo, "Corrupt packet??\n");
    }
    // A record cut short ends the packet.
    macro_rules! fdata {
        ($p:expr, $fmt:expr, $maxbuf:expr) => {
            match smb_fdata(ndo, bp, $p, $fmt, $maxbuf, false)? {
                Some(p) => p,
                None => return Ok(()),
            }
        };
    }
    if qdcount != 0 {
        nd_print!(ndo, "QuestionRecords:\n")?;
        for _ in 0..qdcount {
            let fmt = "|Name=[n1]\nQuestionType=[rw]\nQuestionClass=[rw]\n#";
            p = fdata!(p, fmt, maxbuf);
        }
    }
    if total != 0 {
        nd_print!(ndo, "\nResourceRecords:\n")?;
        for _ in 0..total {
            p = fdata!(p, "Name=[n1]\n#", maxbuf);
            let restype = get_be_u16(bp, p)?;
            p = fdata!(p, "ResType=[rw]\nResClass=[rw]\nTTL=[rU]\n", p + 8);
            let rdlen = get_be_u16(bp, p)?;
            nd_print!(ndo, "ResourceLength={rdlen}\nResourceData=\n")?;
            p += 2;
            if rdlen == 6 {
                let fmt = "AddrType=[rw]\nAddress=[b.b.b.b]\n";
                p = fdata!(p, fmt, p + usize::from(rdlen));
            } else if restype == 0x21 {
                let mut numnames = get_u8(bp, p)?;
                p = fdata!(p, "NumNames=[B]\n", p + 1);
                while numnames != 0 {
                    p = fdata!(p, "Name=[n2]\t#", maxbuf);
                    if tcheck_len(bp, p, 1).is_err() {
                        return nd_print_trunc(ndo);
                    }
                    if p >= maxbuf {
                        return Ok(());
                    }
                    print_name_flags(ndo, get_u8(bp, p)?)?;
                    p += 2;
                    numnames -= 1;
                }
            } else {
                if p >= maxbuf {
                    return Ok(());
                }
                let len = u32::from(rdlen).min(length - bytes_between(0, p));
                smb_data_print(ndo, bp, p, len)?;
                p += usize::from(rdlen);
            }
        }
    }
    if p < maxbuf {
        smb_fdata(ndo, bp, p, "AdditionalData:\n", maxbuf, false)?;
    }
    Ok(())
}

/// SMB directly over TCP, port 445. print-smb.c, smb_tcp_print.
pub fn smb_tcp_print(ndo: &mut Netdissect, bp: &[u8], mut length: u32) -> PrintResult {
    ndo.protocol = "smb_tcp";
    let mut caplen = u32::try_from(bp.len()).unwrap_or(u32::MAX);
    if length < 4 || caplen < 4 {
        return nd_print_trunc(ndo);
    }
    let maxbuf = caplen as usize;
    let smb_len = get_be_u24(bp, 1)?;
    length -= 4;
    caplen -= 4;
    ndo.smb.startbuf = 0;
    let data = 4;
    if smb_len >= 4 && caplen >= 4 && is_smb(bp, data) {
        if smb_len > caplen {
            if smb_len > length {
                nd_print!(ndo, " WARNING: Packet is continued in later TCP segments\n")?;
            } else {
                let more = smb_len - caplen;
                nd_print!(
                    ndo,
                    " WARNING: Short packet. Try increasing the snap length by {more}\n"
                )?;
            }
        } else {
            nd_print!(ndo, " ")?;
        }
        print_smb(ndo, bp, data, maxbuf.min(data + smb_len as usize))
    } else {
        nd_print!(ndo, " SMB-over-TCP packet:(raw data or continuation?)\n")
    }
}

/// The NetBIOS datagram service, UDP port 138. print-smb.c,
/// nbt_udp138_print.
pub fn nbt_udp138_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "nbt_udp138";
    let maxbuf = (length as usize).min(bp.len());
    if maxbuf == 0 {
        return Ok(());
    }
    ndo.smb.startbuf = 0;
    if ndo.vflag < 2 {
        return nd_print!(ndo, "NBT UDP PACKET(138)");
    }
    let fmt = "\n>>> NBT UDP PACKET(138) Res=[rw] ID=[rw] IP=[b.b.b.b] Port=[ru] Length=[ru] Res2=[rw]\nSourceName=[n1]\nDestName=[n1]\n#";
    if let Some(data) = smb_fdata(ndo, bp, 0, fmt, maxbuf, false)? {
        // The magic of SMB needs four bytes.
        if data + 3 < maxbuf && is_smb(bp, data) {
            print_smb(ndo, bp, data, maxbuf)?;
        }
    }
    Ok(())
}

/// NetBEUI frames, which may contain SMB. print-smb.c, netbeui_print.
pub fn netbeui_print(ndo: &mut Netdissect, control: u16, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "netbeui";
    let maxbuf = (length as usize).min(bp.len());
    let len = usize::from(get_le_u16(bp, 0)?);
    let command = get_u8(bp, 4)?;
    let (data2, is_truncated) = if len >= maxbuf {
        (maxbuf, true)
    } else {
        (len, false)
    };
    ndo.smb.startbuf = 0;

    let data = if ndo.vflag < 2 {
        nd_print!(ndo, "NBF Packet: ")?;
        smb_fdata(ndo, bp, 0, "[P5]#", maxbuf, false)?
    } else {
        nd_print!(ndo, "\n>>> NBF Packet\nType=0x{control:X} ")?;
        let fmt = "Length=[u] Signature=[w] Command=[B]\n#";
        smb_fdata(ndo, bp, 0, fmt, maxbuf, false)?
    };
    let Some(data) = data else {
        return Ok(());
    };

    let strings = NBF_STRINGS.get(usize::from(command));
    let next = match strings {
        Some(&(Some(name), nonverbose, verbose)) => {
            if ndo.vflag < 2 {
                nd_print!(ndo, "{name}")?;
                match nonverbose {
                    Some(fmt) => smb_fdata(ndo, bp, data, fmt, data2, false)?,
                    None => Some(data),
                }
            } else {
                nd_print!(ndo, "{name}:\n")?;
                match verbose {
                    Some(fmt) => smb_fdata(ndo, bp, data, fmt, data2, false)?,
                    None => {
                        nd_print!(ndo, "\n")?;
                        Some(data)
                    }
                }
            }
        }
        _ => {
            let fmt = if ndo.vflag < 2 {
                "Unknown NBF Command#"
            } else {
                "Unknown NBF Command\n"
            };
            smb_fdata(ndo, bp, data, fmt, data2, false)?
        }
    };
    if ndo.vflag < 2 || next.is_none() {
        return Ok(());
    }
    // Only these commands contain SMB, and only when the frame is whole.
    if is_truncated || !matches!(command, 0x08 | 0x09 | 0x15 | 0x16) {
        return Ok(());
    }
    if data2 + 3 >= maxbuf {
        return Ok(());
    }
    if is_smb(bp, data2) {
        return print_smb(ndo, bp, data2, maxbuf);
    }
    for i in 0..128 {
        if data2 + i + 3 >= maxbuf {
            break;
        }
        if is_smb(bp, data2 + i) {
            nd_print!(ndo, "found SMB packet at {i}\n")?;
            print_smb(ndo, bp, data2 + i, maxbuf)?;
            break;
        }
    }
    Ok(())
}

/// NetBIOS over IPX, where only the SMB inside is decoded.
/// print-smb.c, ipx_netbios_print.
pub fn ipx_netbios_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "ipx_netbios";
    let maxbuf = (length as usize).min(bp.len());
    ndo.smb.startbuf = 0;
    for i in 0..128 {
        if i + 4 > maxbuf {
            return Ok(());
        }
        if is_smb(bp, i) {
            smb_fdata(ndo, bp, 0, "\n>>> IPX transport ", i, false)?;
            return print_smb(ndo, bp, i, maxbuf);
        }
    }
    smb_fdata(ndo, bp, 0, "\n>>> Unknown IPX ", maxbuf, false)?;
    Ok(())
}

// The tables below come from `python -I maint/smb_tables.py print-smb`.
const SMB_FNS: &[SmbFns] = &[
    SmbFns::new(-1, "SMBunknown", 0, [None, None, None, None], None),
    SmbFns::new(
        0x70,
        "SMBtcon",
        0,
        [
            None,
            Some("Path=[Z]\nPassword=[Z]\nDevice=[Z]\n"),
            Some("MaxXmit=[u]\nTreeId=[u]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(0x71, "SMBtdis", 0, [None, None, None, None], None),
    SmbFns::new(0x11, "SMBexit", 0, [None, None, None, None], None),
    SmbFns::new(0x27, "SMBioctl", 0, [None, None, None, None], None),
    SmbFns::new(
        0x2b,
        "SMBecho",
        0,
        [
            Some("ReverbCount=[u]\n"),
            None,
            Some("SequenceNum=[u]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x74,
        "SMBulogoffX",
        FLG_CHAIN,
        [None, None, None, None],
        None,
    ),
    SmbFns::new(
        0x08,
        "SMBgetatr",
        0,
        [
            None,
            Some("Path=[Z]\n"),
            Some("Attribute=[A]\nTime=[T2]Size=[U]\nRes=([w,w,w,w,w])\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x09,
        "SMBsetatr",
        0,
        [
            Some("Attribute=[A]\nTime=[T2]Res=([w,w,w,w,w])\n"),
            Some("Path=[Z]\n"),
            None,
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x10,
        "SMBchkpth",
        0,
        [None, Some("Path=[Z]\n"), None, None],
        None,
    ),
    SmbFns::new(
        0x81,
        "SMBsearch",
        0,
        [
            Some("Count=[u]\nAttrib=[A]\n"),
            Some(
                "Path=[Z]\nBlkType=[B]\nBlkLen=[u]\n|Res1=[B]\nMask=[s11]\nSrv1=[B]\nDirIndex=[u]\nSrv2=[w]\nRes2=[W]\n",
            ),
            Some("Count=[u]\n"),
            Some(
                "BlkType=[B]\nBlkLen=[u]\n*\nRes1=[B]\nMask=[s11]\nSrv1=[B]\nDirIndex=[u]\nSrv2=[w]\nRes2=[W]\nAttrib=[a]\nTime=[T1]Size=[U]\nName=[s13]\n",
            ),
        ],
        None,
    ),
    SmbFns::new(
        0x02,
        "SMBopen",
        0,
        [
            Some("Mode=[w]\nAttribute=[A]\n"),
            Some("Path=[Z]\n"),
            Some("Handle=[u]\nOAttrib=[A]\nTime=[T2]Size=[U]\nAccess=[w]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x03,
        "SMBcreate",
        0,
        [
            Some("Attrib=[A]\nTime=[T2]"),
            Some("Path=[Z]\n"),
            Some("Handle=[u]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x0f,
        "SMBmknew",
        0,
        [
            Some("Attrib=[A]\nTime=[T2]"),
            Some("Path=[Z]\n"),
            Some("Handle=[u]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x06,
        "SMBunlink",
        0,
        [Some("Attrib=[A]\n"), Some("Path=[Z]\n"), None, None],
        None,
    ),
    SmbFns::new(
        0x0a,
        "SMBread",
        0,
        [
            Some("Handle=[u]\nByteCount=[u]\nOffset=[D]\nCountLeft=[u]\n"),
            None,
            Some("Count=[u]\nRes=([w,w,w,w])\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x0b,
        "SMBwrite",
        0,
        [
            Some("Handle=[u]\nByteCount=[u]\nOffset=[D]\nCountLeft=[u]\n"),
            None,
            Some("Count=[u]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x04,
        "SMBclose",
        0,
        [Some("Handle=[u]\nTime=[T2]"), None, None, None],
        None,
    ),
    SmbFns::new(
        0x00,
        "SMBmkdir",
        0,
        [None, Some("Path=[Z]\n"), None, None],
        None,
    ),
    SmbFns::new(
        0x01,
        "SMBrmdir",
        0,
        [None, Some("Path=[Z]\n"), None, None],
        None,
    ),
    SmbFns::new(
        0x80,
        "SMBdskattr",
        0,
        [
            None,
            None,
            Some("TotalUnits=[u]\nBlocksPerUnit=[u]\nBlockSize=[u]\nFreeUnits=[u]\nMedia=[w]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x07,
        "SMBmv",
        0,
        [
            Some("Attrib=[A]\n"),
            Some("OldPath=[Z]\nNewPath=[Z]\n"),
            None,
            None,
        ],
        None,
    ),
    SmbFns::new(
        -1,
        "SMBsetdir",
        0,
        [None, Some("Path=[Z]\n"), None, None],
        None,
    ),
    SmbFns::new(
        0x12,
        "SMBlseek",
        0,
        [
            Some("Handle=[u]\nMode=[w]\nOffset=[D]\n"),
            Some("Offset=[D]\n"),
            None,
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x05,
        "SMBflush",
        0,
        [Some("Handle=[u]\n"), None, None, None],
        None,
    ),
    SmbFns::new(
        0xc0,
        "SMBsplopen",
        0,
        [
            Some("SetupLen=[u]\nMode=[w]\n"),
            Some("Ident=[Z]\n"),
            Some("Handle=[u]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0xc2,
        "SMBsplclose",
        0,
        [Some("Handle=[u]\n"), None, None, None],
        None,
    ),
    SmbFns::new(
        0xc3,
        "SMBsplretq",
        0,
        [
            Some("MaxCount=[u]\nStartIndex=[u]\n"),
            None,
            Some("Count=[u]\nIndex=[u]\n"),
            Some("*Time=[T2]Status=[B]\nJobID=[u]\nSize=[U]\nRes=[B]Name=[s16]\n"),
        ],
        None,
    ),
    SmbFns::new(
        0xc1,
        "SMBsplwr",
        0,
        [Some("Handle=[u]\n"), None, None, None],
        None,
    ),
    SmbFns::new(
        0x0c,
        "SMBlock",
        0,
        [
            Some("Handle=[u]\nCount=[U]\nOffset=[D]\n"),
            None,
            None,
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x0d,
        "SMBunlock",
        0,
        [
            Some("Handle=[u]\nCount=[U]\nOffset=[D]\n"),
            None,
            None,
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x1a,
        "SMBreadbraw",
        0,
        [
            Some("Handle=[u]\nOffset=[D]\nMaxCount=[u]\nMinCount=[u]\nTimeOut=[D]\nRes=[u]\n"),
            None,
            None,
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x1d,
        "SMBwritebraw",
        0,
        [
            Some(
                "Handle=[u]\nTotalCount=[u]\nRes=[w]\nOffset=[D]\nTimeOut=[D]\nWMode=[w]\nRes2=[W]\n|DataSize=[u]\nDataOff=[u]\n",
            ),
            None,
            Some("WriteRawAck"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x20,
        "SMBwritec",
        0,
        [None, None, Some("Count=[u]\n"), None],
        None,
    ),
    SmbFns::new(
        0x2c,
        "SMBwriteclose",
        0,
        [
            Some("Handle=[u]\nCount=[u]\nOffset=[D]\nTime=[T2]Res=([w,w,w,w,w,w])"),
            None,
            Some("Count=[u]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x13,
        "SMBlockread",
        0,
        [
            Some("Handle=[u]\nByteCount=[u]\nOffset=[D]\nCountLeft=[u]\n"),
            None,
            Some("Count=[u]\nRes=([w,w,w,w])\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x14,
        "SMBwriteunlock",
        0,
        [
            Some("Handle=[u]\nByteCount=[u]\nOffset=[D]\nCountLeft=[u]\n"),
            None,
            Some("Count=[u]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x1b,
        "SMBreadBmpx",
        0,
        [
            Some("Handle=[u]\nOffset=[D]\nMaxCount=[u]\nMinCount=[u]\nTimeOut=[D]\nRes=[w]\n"),
            None,
            Some(
                "Offset=[D]\nTotCount=[u]\nRemaining=[u]\nRes=([w,w])\nDataSize=[u]\nDataOff=[u]\n",
            ),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x1e,
        "SMBwriteBmpx",
        0,
        [
            Some(
                "Handle=[u]\nTotCount=[u]\nRes=[w]\nOffset=[D]\nTimeOut=[D]\nWMode=[w]\nRes2=[W]\nDataSize=[u]\nDataOff=[u]\n",
            ),
            None,
            Some("Remaining=[u]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x1f,
        "SMBwriteBs",
        0,
        [
            Some("Handle=[u]\nTotCount=[u]\nOffset=[D]\nRes=[W]\nDataSize=[u]\nDataOff=[u]\n"),
            None,
            Some("Count=[u]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x22,
        "SMBsetattrE",
        0,
        [
            Some("Handle=[u]\nCreationTime=[T2]AccessTime=[T2]ModifyTime=[T2]"),
            None,
            None,
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x23,
        "SMBgetattrE",
        0,
        [
            Some("Handle=[u]\n"),
            None,
            Some(
                "CreationTime=[T2]AccessTime=[T2]ModifyTime=[T2]Size=[U]\nAllocSize=[U]\nAttribute=[A]\n",
            ),
            None,
        ],
        None,
    ),
    SmbFns::new(0x26, "SMBtranss", 0, [None, None, None, None], None),
    SmbFns::new(0x28, "SMBioctls", 0, [None, None, None, None], None),
    SmbFns::new(
        0x29,
        "SMBcopy",
        0,
        [
            Some("TreeID2=[u]\nOFun=[w]\nFlags=[w]\n"),
            Some("Path=[S]\nNewPath=[S]\n"),
            Some("CopyCount=[u]\n"),
            Some("|ErrStr=[S]\n"),
        ],
        None,
    ),
    SmbFns::new(
        0x2a,
        "SMBmove",
        0,
        [
            Some("TreeID2=[u]\nOFun=[w]\nFlags=[w]\n"),
            Some("Path=[S]\nNewPath=[S]\n"),
            Some("MoveCount=[u]\n"),
            Some("|ErrStr=[S]\n"),
        ],
        None,
    ),
    SmbFns::new(
        0x2d,
        "SMBopenX",
        FLG_CHAIN,
        [
            Some(
                "Com2=[w]\nOff2=[u]\nFlags=[w]\nMode=[w]\nSearchAttrib=[A]\nAttrib=[A]\nTime=[T2]OFun=[w]\nSize=[U]\nTimeOut=[D]\nRes=[W]\n",
            ),
            Some("Path=[S]\n"),
            Some(
                "Com2=[w]\nOff2=[u]\nHandle=[u]\nAttrib=[A]\nTime=[T2]Size=[U]\nAccess=[w]\nType=[w]\nState=[w]\nAction=[w]\nFileID=[W]\nRes=[w]\n",
            ),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x2e,
        "SMBreadX",
        FLG_CHAIN,
        [
            Some(
                "Com2=[w]\nOff2=[u]\nHandle=[u]\nOffset=[D]\nMaxCount=[u]\nMinCount=[u]\nTimeOut=[D]\nCountLeft=[u]\n",
            ),
            None,
            Some(
                "Com2=[w]\nOff2=[u]\nRemaining=[u]\nRes=[W]\nDataSize=[u]\nDataOff=[u]\nRes=([w,w,w,w])\n",
            ),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x2f,
        "SMBwriteX",
        FLG_CHAIN,
        [
            Some(
                "Com2=[w]\nOff2=[u]\nHandle=[u]\nOffset=[D]\nTimeOut=[D]\nWMode=[w]\nCountLeft=[u]\nRes=[w]\nDataSize=[u]\nDataOff=[u]\n",
            ),
            None,
            Some("Com2=[w]\nOff2=[u]\nCount=[u]\nRemaining=[u]\nRes=[W]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0x82,
        "SMBffirst",
        0,
        [
            Some("Count=[u]\nAttrib=[A]\n"),
            Some(
                "Path=[Z]\nBlkType=[B]\nBlkLen=[u]\n|Res1=[B]\nMask=[s11]\nSrv1=[B]\nDirIndex=[u]\nSrv2=[w]\n",
            ),
            Some("Count=[u]\n"),
            Some(
                "BlkType=[B]\nBlkLen=[u]\n*\nRes1=[B]\nMask=[s11]\nSrv1=[B]\nDirIndex=[u]\nSrv2=[w]\nRes2=[W]\nAttrib=[a]\nTime=[T1]Size=[U]\nName=[s13]\n",
            ),
        ],
        None,
    ),
    SmbFns::new(
        0x83,
        "SMBfunique",
        0,
        [
            Some("Count=[u]\nAttrib=[A]\n"),
            Some(
                "Path=[Z]\nBlkType=[B]\nBlkLen=[u]\n|Res1=[B]\nMask=[s11]\nSrv1=[B]\nDirIndex=[u]\nSrv2=[w]\n",
            ),
            Some("Count=[u]\n"),
            Some(
                "BlkType=[B]\nBlkLen=[u]\n*\nRes1=[B]\nMask=[s11]\nSrv1=[B]\nDirIndex=[u]\nSrv2=[w]\nRes2=[W]\nAttrib=[a]\nTime=[T1]Size=[U]\nName=[s13]\n",
            ),
        ],
        None,
    ),
    SmbFns::new(
        0x84,
        "SMBfclose",
        0,
        [
            Some("Count=[u]\nAttrib=[A]\n"),
            Some(
                "Path=[Z]\nBlkType=[B]\nBlkLen=[u]\n|Res1=[B]\nMask=[s11]\nSrv1=[B]\nDirIndex=[u]\nSrv2=[w]\n",
            ),
            Some("Count=[u]\n"),
            Some(
                "BlkType=[B]\nBlkLen=[u]\n*\nRes1=[B]\nMask=[s11]\nSrv1=[B]\nDirIndex=[u]\nSrv2=[w]\nRes2=[W]\nAttrib=[a]\nTime=[T1]Size=[U]\nName=[s13]\n",
            ),
        ],
        None,
    ),
    SmbFns::new(
        0x35,
        "SMBfindnclose",
        0,
        [Some("Handle=[u]\n"), None, None, None],
        None,
    ),
    SmbFns::new(
        0x34,
        "SMBfindclose",
        0,
        [Some("Handle=[u]\n"), None, None, None],
        None,
    ),
    SmbFns::new(
        0xd0,
        "SMBsends",
        0,
        [None, Some("Source=[Z]\nDest=[Z]\n"), None, None],
        None,
    ),
    SmbFns::new(
        0xd5,
        "SMBsendstrt",
        0,
        [
            None,
            Some("Source=[Z]\nDest=[Z]\n"),
            Some("GroupID=[u]\n"),
            None,
        ],
        None,
    ),
    SmbFns::new(
        0xd6,
        "SMBsendend",
        0,
        [Some("GroupID=[u]\n"), None, None, None],
        None,
    ),
    SmbFns::new(
        0xd7,
        "SMBsendtxt",
        0,
        [Some("GroupID=[u]\n"), None, None, None],
        None,
    ),
    SmbFns::new(
        0xd1,
        "SMBsendb",
        0,
        [None, Some("Source=[Z]\nDest=[Z]\n"), None, None],
        None,
    ),
    SmbFns::new(0xd2, "SMBfwdname", 0, [None, None, None, None], None),
    SmbFns::new(0xd3, "SMBcancelf", 0, [None, None, None, None], None),
    SmbFns::new(0xd4, "SMBgetmac", 0, [None, None, None, None], None),
    SmbFns::new(
        0x72,
        "SMBnegprot",
        0,
        [None, None, None, None],
        Some(Handler::Negprot),
    ),
    SmbFns::new(
        0x73,
        "SMBsesssetupX",
        FLG_CHAIN,
        [None, None, None, None],
        Some(Handler::Sesssetup),
    ),
    SmbFns::new(
        0x75,
        "SMBtconX",
        FLG_CHAIN,
        [
            Some("Com2=[w]\nOff2=[u]\nFlags=[w]\nPassLen=[u]\nPasswd&Path&Device=\n"),
            None,
            Some("Com2=[w]\nOff2=[u]\n"),
            Some("ServiceType=[R]\n"),
        ],
        None,
    ),
    SmbFns::new(
        0x24,
        "SMBlockingX",
        FLG_CHAIN,
        [None, None, None, None],
        Some(Handler::Lockingandx),
    ),
    SmbFns::new(
        0x32,
        "SMBtrans2",
        0,
        [None, None, None, None],
        Some(Handler::Trans2),
    ),
    SmbFns::new(0x33, "SMBtranss2", 0, [None, None, None, None], None),
    SmbFns::new(0x0e, "SMBctemp", 0, [None, None, None, None], None),
    SmbFns::new(0x1c, "SMBreadBs", 0, [None, None, None, None], None),
    SmbFns::new(
        0x25,
        "SMBtrans",
        0,
        [None, None, None, None],
        Some(Handler::Trans),
    ),
    SmbFns::new(0xa0, "SMBnttrans", 0, [None, None, None, None], None),
    SmbFns::new(0xa1, "SMBnttranss", 0, [None, None, None, None], None),
    SmbFns::new(
        0xa2,
        "SMBntcreateX",
        FLG_CHAIN,
        [
            Some(
                "Com2=[w]\nOff2=[u]\nRes=[b]\nNameLen=[lu]\nFlags=[W]\nRootDirectoryFid=[U]\nAccessMask=[W]\nAllocationSize=[L]\nExtFileAttributes=[W]\nShareAccess=[W]\nCreateDisposition=[W]\nCreateOptions=[W]\nImpersonationLevel=[W]\nSecurityFlags=[b]\n",
            ),
            Some("Path=[C]\n"),
            Some(
                "Com2=[w]\nOff2=[u]\nOplockLevel=[b]\nFid=[u]\nCreateAction=[W]\nCreateTime=[T3]LastAccessTime=[T3]LastWriteTime=[T3]ChangeTime=[T3]ExtFileAttributes=[W]\nAllocationSize=[L]\nEndOfFile=[L]\nFileType=[w]\nDeviceState=[w]\nDirectory=[b]\n",
            ),
            None,
        ],
        None,
    ),
    SmbFns::new(0xa4, "SMBntcancel", 0, [None, None, None, None], None),
];
const TRANS2_FNS: &[SmbFns] = &[
    SmbFns::new(
        0,
        "TRANSACT2_OPEN",
        0,
        [
            Some(
                "Flags2=[w]\nMode=[w]\nSearchAttrib=[A]\nAttrib=[A]\nTime=[T2]\nOFun=[w]\nSize=[U]\nRes=([w, w, w, w, w])\nPath=[S]",
            ),
            None,
            Some(
                "Handle=[u]\nAttrib=[A]\nTime=[T2]\nSize=[U]\nAccess=[w]\nType=[w]\nState=[w]\nAction=[w]\nInode=[W]\nOffErr=[u]\n|EALength=[u]\n",
            ),
            None,
        ],
        None,
    ),
    SmbFns::new(
        1,
        "TRANSACT2_FINDFIRST",
        0,
        [None, None, None, None],
        Some(Handler::Findfirst),
    ),
    SmbFns::new(2, "TRANSACT2_FINDNEXT", 0, [None, None, None, None], None),
    SmbFns::new(
        3,
        "TRANSACT2_QFSINFO",
        0,
        [None, None, None, None],
        Some(Handler::Qfsinfo),
    ),
    SmbFns::new(4, "TRANSACT2_SETFSINFO", 0, [None, None, None, None], None),
    SmbFns::new(5, "TRANSACT2_QPATHINFO", 0, [None, None, None, None], None),
    SmbFns::new(
        6,
        "TRANSACT2_SETPATHINFO",
        0,
        [None, None, None, None],
        None,
    ),
    SmbFns::new(7, "TRANSACT2_QFILEINFO", 0, [None, None, None, None], None),
    SmbFns::new(
        8,
        "TRANSACT2_SETFILEINFO",
        0,
        [None, None, None, None],
        None,
    ),
    SmbFns::new(9, "TRANSACT2_FSCTL", 0, [None, None, None, None], None),
    SmbFns::new(10, "TRANSACT2_IOCTL", 0, [None, None, None, None], None),
    SmbFns::new(
        11,
        "TRANSACT2_FINDNOTIFYFIRST",
        0,
        [None, None, None, None],
        None,
    ),
    SmbFns::new(
        12,
        "TRANSACT2_FINDNOTIFYNEXT",
        0,
        [None, None, None, None],
        None,
    ),
    SmbFns::new(13, "TRANSACT2_MKDIR", 0, [None, None, None, None], None),
];
const NBF_STRINGS: [NbfStrings; 0x20] = [
    (
        Some("Add Group Name Query"),
        Some(", [P23]Name to add=[n2]#"),
        Some("[P5]ResponseCorrelator=[w]\n[P16]Name to add=[n2]\n"),
    ),
    (
        Some("Add Name Query"),
        Some(", [P23]Name to add=[n2]#"),
        Some("[P5]ResponseCorrelator=[w]\n[P16]Name to add=[n2]\n"),
    ),
    (Some("Name In Conflict"), None, None),
    (Some("Status Query"), None, None),
    (None, None, None),
    (None, None, None),
    (None, None, None),
    (Some("Terminate Trace"), None, None),
    (
        Some("Datagram"),
        None,
        Some("[P7]Destination=[n2]\nSource=[n2]\n"),
    ),
    (
        Some("Broadcast Datagram"),
        None,
        Some("[P7]Destination=[n2]\nSource=[n2]\n"),
    ),
    (
        Some("Name Query"),
        Some(", [P7]Name=[n2]#"),
        Some(
            "[P1]SessionNumber=[B]\nNameType=[B][P2]\nResponseCorrelator=[w]\nName=[n2]\nName of sender=[n2]\n",
        ),
    ),
    (None, None, None),
    (None, None, None),
    (
        Some("Add Name Response"),
        Some(", [P1]GroupName=[w] [P4]Destination=[n2] Source=[n2]#"),
        Some(
            "AddNameInProcess=[B]\nGroupName=[w]\nTransmitCorrelator=[w][P2]\nDestination=[n2]\nSource=[n2]\n",
        ),
    ),
    (
        Some("Name Recognized"),
        None,
        Some(
            "[P1]Data2=[w]\nTransmitCorrelator=[w]\nResponseCorelator=[w]\nDestination=[n2]\nSource=[n2]\n",
        ),
    ),
    (Some("Status Response"), None, None),
    (None, None, None),
    (None, None, None),
    (None, None, None),
    (Some("Terminate Trace"), None, None),
    (
        Some("Data Ack"),
        None,
        Some("[P3]TransmitCorrelator=[w][P2]\nRemoteSessionNumber=[B]\nLocalSessionNumber=[B]\n"),
    ),
    (
        Some("Data First/Middle"),
        None,
        Some(
            "Flags=[{RECEIVE_CONTINUE|NO_ACK||PIGGYBACK_ACK_INCLUDED|}]\nResyncIndicator=[w][P2]\nResponseCorelator=[w]\nRemoteSessionNumber=[B]\nLocalSessionNumber=[B]\n",
        ),
    ),
    (
        Some("Data Only/Last"),
        None,
        Some(
            "Flags=[{|NO_ACK|PIGGYBACK_ACK_ALLOWED|PIGGYBACK_ACK_INCLUDED|}]\nResyncIndicator=[w][P2]\nResponseCorelator=[w]\nRemoteSessionNumber=[B]\nLocalSessionNumber=[B]\n",
        ),
    ),
    (
        Some("Session Confirm"),
        None,
        Some(
            "Data1=[B]\nData2=[w]\nTransmitCorrelator=[w]\nResponseCorelator=[w]\nRemoteSessionNumber=[B]\nLocalSessionNumber=[B]\n",
        ),
    ),
    (
        Some("Session End"),
        None,
        Some("[P1]Data2=[w][P4]\nRemoteSessionNumber=[B]\nLocalSessionNumber=[B]\n"),
    ),
    (
        Some("Session Initialize"),
        None,
        Some(
            "Data1=[B]\nData2=[w]\nTransmitCorrelator=[w]\nResponseCorelator=[w]\nRemoteSessionNumber=[B]\nLocalSessionNumber=[B]\n",
        ),
    ),
    (
        Some("No Receive"),
        None,
        Some(
            "Flags=[{|SEND_NO_ACK}]\nDataBytesAccepted=[b][P4]\nRemoteSessionNumber=[B]\nLocalSessionNumber=[B]\n",
        ),
    ),
    (
        Some("Receive Outstanding"),
        None,
        Some("[P1]DataBytesAccepted=[b][P4]\nRemoteSessionNumber=[B]\nLocalSessionNumber=[B]\n"),
    ),
    (
        Some("Receive Continue"),
        None,
        Some("[P2]TransmitCorrelator=[w]\n[P2]RemoteSessionNumber=[B]\nLocalSessionNumber=[B]\n"),
    ),
    (None, None, None),
    (None, None, None),
    (Some("Session Alive"), None, None),
];
const OPCODE_STR: &[(u32, &str)] = &[
    (0, "QUERY"),
    (5, "REGISTRATION"),
    (6, "RELEASE"),
    (7, "WACK"),
    (8, "REFRESH(8)"),
    (9, "REFRESH"),
    (15, "MULTIHOMED REGISTRATION"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{CLeaf, c_defines, c_initializer, number, read};

    type Row = (i64, String, u32, Vec<CLeaf>);

    fn handler_name(handler: Option<Handler>) -> &'static str {
        match handler {
            None => "NULL",
            Some(Handler::Negprot) => "print_negprot",
            Some(Handler::Sesssetup) => "print_sesssetup",
            Some(Handler::Lockingandx) => "print_lockingandx",
            Some(Handler::Trans2) => "print_trans2",
            Some(Handler::Trans) => "print_trans",
            Some(Handler::Findfirst) => "trans2_findfirst",
            Some(Handler::Qfsinfo) => "trans2_qfsinfo",
        }
    }

    fn rust_rows(list: &[SmbFns]) -> Vec<Row> {
        list.iter()
            .map(|f| {
                let mut descript: Vec<CLeaf> =
                    f.formats.iter().map(|s| CLeaf::opt_str(*s)).collect();
                descript.push(CLeaf::tok(handler_name(f.handler)));
                (i64::from(f.id), f.name.to_owned(), f.flags, descript)
            })
            .collect()
    }

    /// The rows of a table of print-smb.c up to the closing one without a
    /// name. The ids are the numbers of smb.h.
    fn c_rows(table: &str) -> Vec<Row> {
        let smb_h = read("smb.h");
        let ids = c_defines(&smb_h);
        // '\377' is -1 where char is signed, as on x86 Linux.
        assert!(smb_h.contains("#define pSETDIR '\\377'"));
        let source = read("print-smb.c");
        c_initializer(&source, table)
            .into_iter()
            .map_while(|row| {
                let [
                    CLeaf::Tok(id),
                    CLeaf::Str(name),
                    CLeaf::Tok(flags),
                    descript @ ..,
                ] = row.as_slice()
                else {
                    return None;
                };
                let id = match id.strip_prefix('-') {
                    Some(n) => -i64::try_from(number(n)?).ok()?,
                    None if id == "pSETDIR" => -1,
                    None => {
                        i64::try_from(number(id).or_else(|| ids.get(id.as_str()).copied())?).ok()?
                    }
                };
                let flags = match flags.as_str() {
                    "0" => 0,
                    "FLG_CHAIN" => FLG_CHAIN,
                    other => panic!("flags {other}"),
                };
                let descript = match descript {
                    [CLeaf::Tok(t)] if t == "DEFDESCRIPT" => vec![CLeaf::tok("NULL"); 5],
                    other => other.to_vec(),
                };
                Some((id, name.clone(), flags, descript))
            })
            .collect()
    }

    #[test]
    fn tables_of_commands_match_the_original() {
        let smb_fns = c_rows("smb_fns");
        assert!(smb_fns.len() > 70);
        assert_eq!(rust_rows(SMB_FNS), smb_fns);
        let trans2_fns = c_rows("trans2_fns");
        assert_eq!(trans2_fns.len(), 14);
        assert_eq!(rust_rows(TRANS2_FNS), trans2_fns);
    }

    #[test]
    fn netbeui_and_name_service_tables_match_the_original() {
        let source = read("print-smb.c");
        let nbf: Vec<Vec<CLeaf>> = NBF_STRINGS
            .iter()
            .map(|&(a, b, c)| vec![CLeaf::opt_str(a), CLeaf::opt_str(b), CLeaf::opt_str(c)])
            .collect();
        assert_eq!(nbf, c_initializer(&source, "nbf_strings"));

        let opcodes: Vec<Vec<CLeaf>> = OPCODE_STR
            .iter()
            .map(|&(code, name)| vec![CLeaf::Tok(code.to_string()), CLeaf::Str(name.to_owned())])
            .collect();
        let mut c_opcodes = c_initializer(&source, "opcode_str");
        assert_eq!(
            c_opcodes.pop(),
            Some(vec![CLeaf::tok("0"), CLeaf::tok("NULL")])
        );
        assert_eq!(opcodes, c_opcodes);
    }

    #[test]
    fn unknown_commands_take_the_first_row() {
        let name = |id| SMB_FNS.get(smbfind(id, SMB_FNS)).map(|f| f.name);
        assert_eq!(name(0x72), Some("SMBnegprot"));
        assert_eq!(name(0xfe), Some("SMBunknown"));
        assert_eq!(smbfind(99, TRANS2_FNS), 0);
        assert_eq!(TRANS2_FNS.first().map(|f| f.name), Some("TRANSACT2_OPEN"));
    }
}
