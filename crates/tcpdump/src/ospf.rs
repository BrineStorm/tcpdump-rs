// Copyright (c) 1991, 1993, 1994, 1995, 1996, 1997
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code distributions
// retain the above copyright notice and this paragraph in its entirety, (2)
// distributions including binary code include the above copyright notice and
// this paragraph in its entirety in the documentation or other materials
// provided with the distribution, and (3) all advertising materials mentioning
// features or use of this software display the following acknowledgement:
// ``This product includes software developed by the University of California,
// Lawrence Berkeley Laboratory and its contributors.'' Neither the name of
// the University nor the names of its contributors may be used to endorse
// or promote products derived from this software without specific prior
// written permission.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.
//
// OSPF support contributed by Jeffrey Honig (jch@mitchell.cit.cornell.edu)

//! The constants that OSPF versions 2 and 3 share, after ospf.h.

// The packet types.
pub const OSPF_TYPE_HELLO: u8 = 1;
pub const OSPF_TYPE_DD: u8 = 2;
pub const OSPF_TYPE_LS_REQ: u8 = 3;
pub const OSPF_TYPE_LS_UPDATE: u8 = 4;
pub const OSPF_TYPE_LS_ACK: u8 = 5;

// The breakdown of the metric of a summary LSA.
pub const SLA_MASK_METRIC: u32 = 0x00ff_ffff;

// The breakdown of the metric of an AS external LSA.
pub const ASLA_FLAG_EXTERNAL: u32 = 0x8000_0000;
pub const ASLA_MASK_METRIC: u32 = 0x00ff_ffff;

/// The header of the link-local signaling data, RFC 5613 section 2.2.
pub const OSPF_LLS_HDRLEN: u32 = 4;

/// `sizeof(struct lsa_hdr)`, the header of an LSA.
pub const LSA_HDR_LEN: usize = 20;
