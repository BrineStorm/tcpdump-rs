// Sun RPC is a product of Sun Microsystems, Inc. and is provided for
// unrestricted use provided that this legend is included on all tape
// media and as a part of the software program in whole or part.  Users
// may copy or modify Sun RPC without charge, but are not authorized
// to license or distribute it to anyone else except as part of a product or
// program developed by the user.
//
// SUN RPC IS PROVIDED AS IS WITH NO WARRANTIES OF ANY KIND INCLUDING THE
// WARRANTIES OF DESIGN, MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE, OR ARISING FROM A COURSE OF DEALING, USAGE OR TRADE PRACTICE.
//
// Sun RPC is provided with no support and without any obligation on the
// part of Sun Microsystems, Inc. to assist in its use, correction,
// modification or enhancement.
//
// SUN MICROSYSTEMS, INC. SHALL HAVE NO LIABILITY WITH RESPECT TO THE
// INFRINGEMENT OF COPYRIGHTS, TRADE SECRETS OR ANY PATENTS BY SUN RPC
// OR ANY PART THEREOF.
//
// In no event will Sun Microsystems, Inc. be liable for any lost revenue
// or profits or other special, indirect and consequential damages, even if
// Sun has been advised of the possibility of such damages.
//
// Sun Microsystems, Inc.
// 2550 Garcia Avenue
// Mountain View, California  94043
//
// Copyright (C) 1984, Sun Microsystems, Inc.

//! The layout of an RPC message, after rpc_msg.h and rpc_auth.h.

// `enum sunrpc_msg_type`.
pub const SUNRPC_CALL: u32 = 0;
pub const SUNRPC_REPLY: u32 = 1;

// `enum sunrpc_reply_stat`.
pub const SUNRPC_MSG_ACCEPTED: u32 = 0;
pub const SUNRPC_MSG_DENIED: u32 = 1;

// `enum sunrpc_accept_stat`.
pub const SUNRPC_SUCCESS: u32 = 0;
pub const SUNRPC_PROG_UNAVAIL: u32 = 1;
pub const SUNRPC_PROG_MISMATCH: u32 = 2;
pub const SUNRPC_PROC_UNAVAIL: u32 = 3;
pub const SUNRPC_GARBAGE_ARGS: u32 = 4;
pub const SUNRPC_SYSTEM_ERR: u32 = 5;

// `enum sunrpc_reject_stat`.
pub const SUNRPC_RPC_MISMATCH: u32 = 0;
pub const SUNRPC_AUTH_ERROR: u32 = 1;

// `enum sunrpc_auth_stat` of rpc_auth.h.
pub const SUNRPC_AUTH_OK: u32 = 0;
pub const SUNRPC_AUTH_BADCRED: u32 = 1;
pub const SUNRPC_AUTH_REJECTEDCRED: u32 = 2;
pub const SUNRPC_AUTH_BADVERF: u32 = 3;
pub const SUNRPC_AUTH_REJECTEDVERF: u32 = 4;
pub const SUNRPC_AUTH_TOOWEAK: u32 = 5;
pub const SUNRPC_AUTH_INVALIDRESP: u32 = 6;
pub const SUNRPC_AUTH_FAILED: u32 = 7;

// The offsets in `struct sunrpc_msg`.
pub const RM_XID: usize = 0;
pub const RM_DIRECTION: usize = 4;
/// `rm_call.cb_vers`, the version of the program.
pub const CB_VERS: usize = 16;
/// `rm_call.cb_proc`.
pub const CB_PROC: usize = 20;
/// `rm_call.cb_cred`, the flavor and the length of the credentials.
pub const CB_CRED: usize = 24;
/// `rm_reply.rp_stat`.
pub const RP_STAT: usize = 8;
/// The verifier of an accepted reply, right after `rp_stat` on the wire.
pub const AR_VERF: usize = 12;
/// `rm_reply.rp_reject.rj_stat`.
pub const RJ_STAT: usize = 12;
/// `rm_reply.rp_reject.rj_vers.low`, which shares its place with `rj_why`.
pub const RJ_VERS_LOW: usize = 16;
pub const RJ_VERS_HIGH: usize = 20;
pub const RJ_WHY: usize = 16;
