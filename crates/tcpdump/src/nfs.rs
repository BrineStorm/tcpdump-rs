// Copyright (c) 1989, 1993
//	The Regents of the University of California.  All rights reserved.
//
// This code is derived from software contributed to Berkeley by
// Rick Macklem at The University of Guelph.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. All advertising materials mentioning features or use of this software
//    must display the following acknowledgement:
//	This product includes software developed by the University of
//	California, Berkeley and its contributors.
// 4. Neither the name of the University nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.

//! The constants of NFS versions 2 and 3, after nfs.h.

pub const NFS_PORT: u16 = 2049;
pub const NFS_VER3: u32 = 3;

/// The size of a file handle of version 2.
pub const NFSX_V2FH: u32 = 32;
/// The largest file handle of version 3.
pub const NFSX_V3FHMAX: u32 = 64;

// The sizes of the attributes of a file and of a file system.
pub const NFSX_V2FATTR: usize = 68;
pub const NFSX_V2STATFS: usize = 20;
pub const NFSX_V3FATTR: usize = 84;
pub const NFSX_V3STATFS: usize = 52;
pub const NFSX_V3FSINFO: usize = 48;

// The procedures with the numbers of version 3. Version 2 maps its own
// numbers on these.
pub const NFSPROC_NULL: u32 = 0;
pub const NFSPROC_GETATTR: u32 = 1;
pub const NFSPROC_SETATTR: u32 = 2;
pub const NFSPROC_LOOKUP: u32 = 3;
pub const NFSPROC_ACCESS: u32 = 4;
pub const NFSPROC_READLINK: u32 = 5;
pub const NFSPROC_READ: u32 = 6;
pub const NFSPROC_WRITE: u32 = 7;
pub const NFSPROC_CREATE: u32 = 8;
pub const NFSPROC_MKDIR: u32 = 9;
pub const NFSPROC_SYMLINK: u32 = 10;
pub const NFSPROC_MKNOD: u32 = 11;
pub const NFSPROC_REMOVE: u32 = 12;
pub const NFSPROC_RMDIR: u32 = 13;
pub const NFSPROC_RENAME: u32 = 14;
pub const NFSPROC_LINK: u32 = 15;
pub const NFSPROC_READDIR: u32 = 16;
pub const NFSPROC_READDIRPLUS: u32 = 17;
pub const NFSPROC_FSSTAT: u32 = 18;
pub const NFSPROC_FSINFO: u32 = 19;
pub const NFSPROC_PATHCONF: u32 = 20;
pub const NFSPROC_COMMIT: u32 = 21;
/// The procedures of version 2 that version 3 dropped.
pub const NFSPROC_NOOP: u32 = 25;
/// The count of procedure numbers of version 2.
pub const NFS_NPROCS: u32 = 26;

/// A time of `sattr3` that the client sets.
pub const NFSV3SATTRTIME_TOCLIENT: u32 = 2;

// The bits of the access mask of version 3.
pub const NFSV3ACCESS_READ: u32 = 0x01;
pub const NFSV3ACCESS_LOOKUP: u32 = 0x02;
pub const NFSV3ACCESS_MODIFY: u32 = 0x04;
pub const NFSV3ACCESS_EXTEND: u32 = 0x08;
pub const NFSV3ACCESS_DELETE: u32 = 0x10;
pub const NFSV3ACCESS_EXECUTE: u32 = 0x20;
pub const NFSV3ACCESS_FULL: u32 = 0x3f;

// The file types, `nfs_type`.
pub const NFNON: u32 = 0;
pub const NFREG: u32 = 1;
pub const NFDIR: u32 = 2;
pub const NFBLK: u32 = 3;
pub const NFCHR: u32 = 4;
pub const NFLNK: u32 = 5;
#[cfg(test)]
pub const NFSOCK: u32 = 6;
pub const NFFIFO: u32 = 7;
