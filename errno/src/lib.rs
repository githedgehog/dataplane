// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Linux's errno values, meanings, and lookups
//!
//! The values come from [`libc`] rather than from a list of our own. Other C libraries number many
//! errors differently: newlib's `ENOTSUP` is 134, and Linux's is 95.
//!
//! This code is tedious but quite safe.
//!
//! It is also perfectly happy to work in `no_std` environments, which other `errno` oriented crates
//! do not seem to.

#![cfg_attr(not(test), no_std)]
#![deny(clippy::all, clippy::pedantic)]
#![forbid(
    clippy::expect_used,
    clippy::missing_errors_doc,
    clippy::panic,
    clippy::unwrap_used,
    missing_docs,
    unsafe_code
)]

/// No error, operation succeeded
pub const SUCCESS: i32 = 0;
///  Not super-user
pub const EPERM: i32 = libc::EPERM;
///  No such file or directory
pub const ENOENT: i32 = libc::ENOENT;
///  No such process
pub const ESRCH: i32 = libc::ESRCH;
///  Interrupted system call
pub const EINTR: i32 = libc::EINTR;
///  I/O error
pub const EIO: i32 = libc::EIO;
///  No such device or address
pub const ENXIO: i32 = libc::ENXIO;
///  Arg list too long
pub const E2BIG: i32 = libc::E2BIG;
///  Exec format error
pub const ENOEXEC: i32 = libc::ENOEXEC;
///  Bad file number
pub const EBADF: i32 = libc::EBADF;
/// No children
pub const ECHILD: i32 = libc::ECHILD;
/// No more processes
pub const EAGAIN: i32 = libc::EAGAIN;
/// Not enough memory
pub const ENOMEM: i32 = libc::ENOMEM;
/// Permission denied
pub const EACCES: i32 = libc::EACCES;
/// Bad address
pub const EFAULT: i32 = libc::EFAULT;
/// Block device required
pub const ENOTBLK: i32 = libc::ENOTBLK;
/// Mount device busy
pub const EBUSY: i32 = libc::EBUSY;
/// File exists
pub const EEXIST: i32 = libc::EEXIST;
/// Cross-device link
pub const EXDEV: i32 = libc::EXDEV;
/// No such device
pub const ENODEV: i32 = libc::ENODEV;
/// Not a directory
pub const ENOTDIR: i32 = libc::ENOTDIR;
/// Is a directory
pub const EISDIR: i32 = libc::EISDIR;
/// Invalid argument
pub const EINVAL: i32 = libc::EINVAL;
/// Too many open files in the system
pub const ENFILE: i32 = libc::ENFILE;
/// Too many open files
pub const EMFILE: i32 = libc::EMFILE;
/// Not a typewriter
pub const ENOTTY: i32 = libc::ENOTTY;
/// Text file busy
pub const ETXTBSY: i32 = libc::ETXTBSY;
/// File too large
pub const EFBIG: i32 = libc::EFBIG;
/// No space left on a device
pub const ENOSPC: i32 = libc::ENOSPC;
/// Illegal seek
pub const ESPIPE: i32 = libc::ESPIPE;
/// Read-only file system
pub const EROFS: i32 = libc::EROFS;
/// Too many links
pub const EMLINK: i32 = libc::EMLINK;
/// Broken pipe
pub const EPIPE: i32 = libc::EPIPE;
/// Math arg out of the domain of func
pub const EDOM: i32 = libc::EDOM;
/// Math result not representable
pub const ERANGE: i32 = libc::ERANGE;
/// No message of desired type
pub const ENOMSG: i32 = libc::ENOMSG;
/// Identifier removed
pub const EIDRM: i32 = libc::EIDRM;
/// Channel number out of range
pub const ECHRNG: i32 = libc::ECHRNG;
/// Level 2 not synchronized
pub const EL2NSYNC: i32 = libc::EL2NSYNC;
/// Level 3 halted
pub const EL3HLT: i32 = libc::EL3HLT;
/// Level 3 reset
pub const EL3RST: i32 = libc::EL3RST;
/// Link number out of range
pub const ELNRNG: i32 = libc::ELNRNG;
/// Protocol driver not attached
pub const EUNATCH: i32 = libc::EUNATCH;
/// No CSI structure available
pub const ENOCSI: i32 = libc::ENOCSI;
/// Level 2 halted
pub const EL2HLT: i32 = libc::EL2HLT;
/// Deadlock condition
pub const EDEADLK: i32 = libc::EDEADLK;
/// No record locks available
pub const ENOLCK: i32 = libc::ENOLCK;
/// Invalid exchange
pub const EBADE: i32 = libc::EBADE;
/// Invalid request descriptor
pub const EBADR: i32 = libc::EBADR;
/// Exchange full
pub const EXFULL: i32 = libc::EXFULL;
/// No anode
pub const ENOANO: i32 = libc::ENOANO;
/// Invalid request code
pub const EBADRQC: i32 = libc::EBADRQC;
/// Invalid slot
pub const EBADSLT: i32 = libc::EBADSLT;
/// Deadlock condition. On Linux this is [`EDEADLK`].
pub const EDEADLOCK: i32 = libc::EDEADLOCK;
/// Bad font file fmt
pub const EBFONT: i32 = libc::EBFONT;
/// Device not a stream
pub const ENOSTR: i32 = libc::ENOSTR;
/// No data (for no delay io)
pub const ENODATA: i32 = libc::ENODATA;
/// Timer expired
pub const ETIME: i32 = libc::ETIME;
/// Out of streams resources
pub const ENOSR: i32 = libc::ENOSR;
/// Machine is not on the network
pub const ENONET: i32 = libc::ENONET;
/// Package not installed
pub const ENOPKG: i32 = libc::ENOPKG;
/// The object is remote
pub const EREMOTE: i32 = libc::EREMOTE;
/// The link has been severed
pub const ENOLINK: i32 = libc::ENOLINK;
/// Advertise error
pub const EADV: i32 = libc::EADV;
/// Srmount error
pub const ESRMNT: i32 = libc::ESRMNT;
/// Communication error on send
pub const ECOMM: i32 = libc::ECOMM;
/// Protocol error
pub const EPROTO: i32 = libc::EPROTO;
/// Multihop attempted
pub const EMULTIHOP: i32 = libc::EMULTIHOP;
/// RFS specific error
pub const EDOTDOT: i32 = libc::EDOTDOT;
/// Trying to read an unreadable message
pub const EBADMSG: i32 = libc::EBADMSG;
/// Given log name not unique
pub const ENOTUNIQ: i32 = libc::ENOTUNIQ;
/// f.d. invalid for this operation
pub const EBADFD: i32 = libc::EBADFD;
/// Remote address changed
pub const EREMCHG: i32 = libc::EREMCHG;
/// Can't access a necessary shared lib
pub const ELIBACC: i32 = libc::ELIBACC;
/// Accessing a corrupted shared lib
pub const ELIBBAD: i32 = libc::ELIBBAD;
/// .lib section in a.out corrupted
pub const ELIBSCN: i32 = libc::ELIBSCN;
/// Attempting to link in too many libs
pub const ELIBMAX: i32 = libc::ELIBMAX;
/// Attempting to exec a shared library
pub const ELIBEXEC: i32 = libc::ELIBEXEC;
/// Function is not implemented
pub const ENOSYS: i32 = libc::ENOSYS;
/// Directory is not empty
pub const ENOTEMPTY: i32 = libc::ENOTEMPTY;
/// File or path name too long
pub const ENAMETOOLONG: i32 = libc::ENAMETOOLONG;
/// Too many symbolic links
pub const ELOOP: i32 = libc::ELOOP;
/// Operation not supported. On Linux this is [`ENOTSUP`].
pub const EOPNOTSUPP: i32 = libc::EOPNOTSUPP;
/// Protocol family is not supported
pub const EPFNOSUPPORT: i32 = libc::EPFNOSUPPORT;
/// Connection reset by peer
pub const ECONNRESET: i32 = libc::ECONNRESET;
/// No buffer space available
pub const ENOBUFS: i32 = libc::ENOBUFS;
/// Address family is not supported by protocol family
pub const EAFNOSUPPORT: i32 = libc::EAFNOSUPPORT;
/// Protocol wrong type for socket
pub const EPROTOTYPE: i32 = libc::EPROTOTYPE;
/// Socket operation on non-socket
pub const ENOTSOCK: i32 = libc::ENOTSOCK;
/// Protocol not available
pub const ENOPROTOOPT: i32 = libc::ENOPROTOOPT;
/// Can't send after socket shutdown
pub const ESHUTDOWN: i32 = libc::ESHUTDOWN;
/// Connection refused
pub const ECONNREFUSED: i32 = libc::ECONNREFUSED;
/// Address already in use
pub const EADDRINUSE: i32 = libc::EADDRINUSE;
/// Connection aborted
pub const ECONNABORTED: i32 = libc::ECONNABORTED;
/// Network is unreachable
pub const ENETUNREACH: i32 = libc::ENETUNREACH;
/// Network interface is not configured
pub const ENETDOWN: i32 = libc::ENETDOWN;
/// Connection timed out
pub const ETIMEDOUT: i32 = libc::ETIMEDOUT;
/// Host is down
pub const EHOSTDOWN: i32 = libc::EHOSTDOWN;
/// Host is unreachable
pub const EHOSTUNREACH: i32 = libc::EHOSTUNREACH;
/// Operation now in progress
pub const EINPROGRESS: i32 = libc::EINPROGRESS;
/// Operation already in progress
pub const EALREADY: i32 = libc::EALREADY;
/// Destination address required
pub const EDESTADDRREQ: i32 = libc::EDESTADDRREQ;
/// Message too long
pub const EMSGSIZE: i32 = libc::EMSGSIZE;
/// Unknown protocol
pub const EPROTONOSUPPORT: i32 = libc::EPROTONOSUPPORT;
/// Socket type is not supported
pub const ESOCKTNOSUPPORT: i32 = libc::ESOCKTNOSUPPORT;
/// Address not available
pub const EADDRNOTAVAIL: i32 = libc::EADDRNOTAVAIL;
/// Network dropped connection on reset
pub const ENETRESET: i32 = libc::ENETRESET;
/// Socket is already connected
pub const EISCONN: i32 = libc::EISCONN;
/// Socket is not connected
pub const ENOTCONN: i32 = libc::ENOTCONN;
/// The number of "in-flight" file descriptors exceeds the
/// `RLIMIT_NOFILE` resource limit, and the caller does not have
/// the `CAP_SYS_RESOURCE` capability.
pub const ETOOMANYREFS: i32 = libc::ETOOMANYREFS;
/// The file quota system is confused because there are too many users.
pub const EUSERS: i32 = libc::EUSERS;
/// The user's disk quota was exceeded.
pub const EDQUOT: i32 = libc::EDQUOT;
/// Stale NFS file handle.
///
/// This indicates an internal confusion in the NFS system, which is due to file system
/// rearrangements on the server host.
/// Repairing this condition usually requires unmounting and remounting the NFS file system on the
/// local host.
pub const ESTALE: i32 = libc::ESTALE;
/// Operation not supported
pub const ENOTSUP: i32 = libc::ENOTSUP;
/// No medium (in tape drive)
pub const ENOMEDIUM: i32 = libc::ENOMEDIUM;
/// While decoding a multibyte character the function came along an invalid or an incomplete
/// sequence of bytes or the given wide character is invalid.
pub const EILSEQ: i32 = libc::EILSEQ;
/// Value too large for defined data type
pub const EOVERFLOW: i32 = libc::EOVERFLOW;
/// Interrupted system call should be restarted
pub const ERESTART: i32 = libc::ERESTART;
/// Streams pipe error
pub const ESTRPIPE: i32 = libc::ESTRPIPE;
/// Structure needs cleaning
pub const EUCLEAN: i32 = libc::EUCLEAN;
/// Not a XENIX named type file
pub const ENOTNAM: i32 = libc::ENOTNAM;
/// No XENIX semaphores available
pub const ENAVAIL: i32 = libc::ENAVAIL;
/// Is a named type file
pub const EISNAM: i32 = libc::EISNAM;
/// Remote I/O error
pub const EREMOTEIO: i32 = libc::EREMOTEIO;
/// Wrong medium type
pub const EMEDIUMTYPE: i32 = libc::EMEDIUMTYPE;
/// Operation canceled
pub const ECANCELED: i32 = libc::ECANCELED;
/// Required key not available
pub const ENOKEY: i32 = libc::ENOKEY;
/// Key has expired
pub const EKEYEXPIRED: i32 = libc::EKEYEXPIRED;
/// Key has been revoked
pub const EKEYREVOKED: i32 = libc::EKEYREVOKED;
/// Key was rejected by service
pub const EKEYREJECTED: i32 = libc::EKEYREJECTED;
/// Owner died
pub const EOWNERDEAD: i32 = libc::EOWNERDEAD;
/// State not recoverable
pub const ENOTRECOVERABLE: i32 = libc::ENOTRECOVERABLE;
/// Operation not possible due to RF-kill
pub const ERFKILL: i32 = libc::ERFKILL;
/// Memory page has hardware error
pub const EHWPOISON: i32 = libc::EHWPOISON;

///  Not super-user
pub const NEG_EPERM: i32 = -EPERM;
///  No such file or directory
pub const NEG_ENOENT: i32 = -ENOENT;
///  No such process
pub const NEG_ESRCH: i32 = -ESRCH;
///  Interrupted system call
pub const NEG_EINTR: i32 = -EINTR;
///  I/O error
pub const NEG_EIO: i32 = -EIO;
///  No such device or address
pub const NEG_ENXIO: i32 = -ENXIO;
///  Arg list too long
pub const NEG_E2BIG: i32 = -E2BIG;
///  Exec format error
pub const NEG_ENOEXEC: i32 = -ENOEXEC;
///  Bad file number
pub const NEG_EBADF: i32 = -EBADF;
/// No children
pub const NEG_ECHILD: i32 = -ECHILD;
/// No more processes
pub const NEG_EAGAIN: i32 = -EAGAIN;
/// Not enough memory
pub const NEG_ENOMEM: i32 = -ENOMEM;
/// Permission denied
pub const NEG_EACCES: i32 = -EACCES;
/// Bad address
pub const NEG_EFAULT: i32 = -EFAULT;
/// Block device required
pub const NEG_ENOTBLK: i32 = -ENOTBLK;
/// Mount device busy
pub const NEG_EBUSY: i32 = -EBUSY;
/// File exists
pub const NEG_EEXIST: i32 = -EEXIST;
/// Cross-device link
pub const NEG_EXDEV: i32 = -EXDEV;
/// No such device
pub const NEG_ENODEV: i32 = -ENODEV;
/// Not a directory
pub const NEG_ENOTDIR: i32 = -ENOTDIR;
/// Is a directory
pub const NEG_EISDIR: i32 = -EISDIR;
/// Invalid argument
pub const NEG_EINVAL: i32 = -EINVAL;
/// Too many open files in the system
pub const NEG_ENFILE: i32 = -ENFILE;
/// Too many open files
pub const NEG_EMFILE: i32 = -EMFILE;
/// Not a typewriter
pub const NEG_ENOTTY: i32 = -ENOTTY;
/// Text file busy
pub const NEG_ETXTBSY: i32 = -ETXTBSY;
/// File too large
pub const NEG_EFBIG: i32 = -EFBIG;
/// No space left on a device
pub const NEG_ENOSPC: i32 = -ENOSPC;
/// Illegal seek
pub const NEG_ESPIPE: i32 = -ESPIPE;
/// Read-only file system
pub const NEG_EROFS: i32 = -EROFS;
/// Too many links
pub const NEG_EMLINK: i32 = -EMLINK;
/// Broken pipe
pub const NEG_EPIPE: i32 = -EPIPE;
/// Math arg out of the domain of func
pub const NEG_EDOM: i32 = -EDOM;
/// Math result not representable
pub const NEG_ERANGE: i32 = -ERANGE;
/// No message of desired type
pub const NEG_ENOMSG: i32 = -ENOMSG;
/// Identifier removed
pub const NEG_EIDRM: i32 = -EIDRM;
/// Channel number out of range
pub const NEG_ECHRNG: i32 = -ECHRNG;
/// Level 2 not synchronized
pub const NEG_EL2NSYNC: i32 = -EL2NSYNC;
/// Level 3 halted
pub const NEG_EL3HLT: i32 = -EL3HLT;
/// Level 3 reset
pub const NEG_EL3RST: i32 = -EL3RST;
/// Link number out of range
pub const NEG_ELNRNG: i32 = -ELNRNG;
/// Protocol driver not attached
pub const NEG_EUNATCH: i32 = -EUNATCH;
/// No CSI structure available
pub const NEG_ENOCSI: i32 = -ENOCSI;
/// Level 2 halted
pub const NEG_EL2HLT: i32 = -EL2HLT;
/// Deadlock condition
pub const NEG_EDEADLK: i32 = -EDEADLK;
/// No record locks available
pub const NEG_ENOLCK: i32 = -ENOLCK;
/// Invalid exchange
pub const NEG_EBADE: i32 = -EBADE;
/// Invalid request descriptor
pub const NEG_EBADR: i32 = -EBADR;
/// Exchange full
pub const NEG_EXFULL: i32 = -EXFULL;
/// No anode
pub const NEG_ENOANO: i32 = -ENOANO;
/// Invalid request code
pub const NEG_EBADRQC: i32 = -EBADRQC;
/// Invalid slot
pub const NEG_EBADSLT: i32 = -EBADSLT;
/// Deadlock condition. On Linux this is [`NEG_EDEADLK`].
pub const NEG_EDEADLOCK: i32 = -EDEADLOCK;
/// Bad font file fmt
pub const NEG_EBFONT: i32 = -EBFONT;
/// Device not a stream
pub const NEG_ENOSTR: i32 = -ENOSTR;
/// No data (for no delay io)
pub const NEG_ENODATA: i32 = -ENODATA;
/// Timer expired
pub const NEG_ETIME: i32 = -ETIME;
/// Out of streams resources
pub const NEG_ENOSR: i32 = -ENOSR;
/// Machine is not on the network
pub const NEG_ENONET: i32 = -ENONET;
/// Package not installed
pub const NEG_ENOPKG: i32 = -ENOPKG;
/// The object is remote
pub const NEG_EREMOTE: i32 = -EREMOTE;
/// The link has been severed
pub const NEG_ENOLINK: i32 = -ENOLINK;
/// Advertise error
pub const NEG_EADV: i32 = -EADV;
/// Srmount error
pub const NEG_ESRMNT: i32 = -ESRMNT;
/// Communication error on send
pub const NEG_ECOMM: i32 = -ECOMM;
/// Protocol error
pub const NEG_EPROTO: i32 = -EPROTO;
/// Multihop attempted
pub const NEG_EMULTIHOP: i32 = -EMULTIHOP;
/// RFS specific error
pub const NEG_EDOTDOT: i32 = -EDOTDOT;
/// Trying to read an unreadable message
pub const NEG_EBADMSG: i32 = -EBADMSG;
/// Given log name not unique
pub const NEG_ENOTUNIQ: i32 = -ENOTUNIQ;
/// f.d. invalid for this operation
pub const NEG_EBADFD: i32 = -EBADFD;
/// Remote address changed
pub const NEG_EREMCHG: i32 = -EREMCHG;
/// Can't access a necessary shared lib
pub const NEG_ELIBACC: i32 = -ELIBACC;
/// Accessing a corrupted shared lib
pub const NEG_ELIBBAD: i32 = -ELIBBAD;
/// .lib section in a.out corrupted
pub const NEG_ELIBSCN: i32 = -ELIBSCN;
/// Attempting to link in too many libs
pub const NEG_ELIBMAX: i32 = -ELIBMAX;
/// Attempting to exec a shared library
pub const NEG_ELIBEXEC: i32 = -ELIBEXEC;
/// Function is not implemented
pub const NEG_ENOSYS: i32 = -ENOSYS;
/// Directory is not empty
pub const NEG_ENOTEMPTY: i32 = -ENOTEMPTY;
/// File or path name too long
pub const NEG_ENAMETOOLONG: i32 = -ENAMETOOLONG;
/// Too many symbolic links
pub const NEG_ELOOP: i32 = -ELOOP;
/// Operation not supported. On Linux this is [`NEG_ENOTSUP`].
pub const NEG_EOPNOTSUPP: i32 = -EOPNOTSUPP;
/// Protocol family is not supported
pub const NEG_EPFNOSUPPORT: i32 = -EPFNOSUPPORT;
/// Connection reset by peer
pub const NEG_ECONNRESET: i32 = -ECONNRESET;
/// No buffer space available
pub const NEG_ENOBUFS: i32 = -ENOBUFS;
/// ess family is not supported by protocol family
pub const NEG_EAFNOSUPPORT: i32 = -EAFNOSUPPORT;
/// Protocol wrong type for socket
pub const NEG_EPROTOTYPE: i32 = -EPROTOTYPE;
/// Socket operation on non-socket
pub const NEG_ENOTSOCK: i32 = -ENOTSOCK;
/// Protocol not available
pub const NEG_ENOPROTOOPT: i32 = -ENOPROTOOPT;
/// Can't send after socket shutdown
pub const NEG_ESHUTDOWN: i32 = -ESHUTDOWN;
/// Connection refused
pub const NEG_ECONNREFUSED: i32 = -ECONNREFUSED;
/// Address already in use
pub const NEG_EADDRINUSE: i32 = -EADDRINUSE;
/// Connection aborted
pub const NEG_ECONNABORTED: i32 = -ECONNABORTED;
/// Network is unreachable
pub const NEG_ENETUNREACH: i32 = -ENETUNREACH;
/// Network interface is not configured
pub const NEG_ENETDOWN: i32 = -ENETDOWN;
/// Connection timed out
pub const NEG_ETIMEDOUT: i32 = -ETIMEDOUT;
/// Host is down
pub const NEG_EHOSTDOWN: i32 = -EHOSTDOWN;
/// Host is unreachable
pub const NEG_EHOSTUNREACH: i32 = -EHOSTUNREACH;
/// Operation now in progress
pub const NEG_EINPROGRESS: i32 = -EINPROGRESS;
/// Operation already in progress
pub const NEG_EALREADY: i32 = -EALREADY;
/// Destination address required
pub const NEG_EDESTADDRREQ: i32 = -EDESTADDRREQ;
/// Message too long
pub const NEG_EMSGSIZE: i32 = -EMSGSIZE;
/// Unknown protocol
pub const NEG_EPROTONOSUPPORT: i32 = -EPROTONOSUPPORT;
/// Socket type is not supported
pub const NEG_ESOCKTNOSUPPORT: i32 = -ESOCKTNOSUPPORT;
/// Address not available
pub const NEG_EADDRNOTAVAIL: i32 = -EADDRNOTAVAIL;
/// Network dropped connection on reset
pub const NEG_ENETRESET: i32 = -ENETRESET;
/// Socket is already connected
pub const NEG_EISCONN: i32 = -EISCONN;
/// Socket is not connected
pub const NEG_ENOTCONN: i32 = -ENOTCONN;
/// This error can occur for `sendmsg(2)` when sending a file descriptor as ancillary data over a
/// UNIX domain socket.
///
/// It occurs if the number of "in-flight" file descriptors exceeds the `RLIMIT_NOFILE` resource
/// limit and the caller does not have the `CAP_SYS_RESOURCE` capability. An in-flight file
/// descriptor is one that has been sent using `sendmsg(2)` but has not yet been accepted in the
/// recipient process using `recvmsg(2)`.
///
/// This error has been diagnosed since mainline Linux 4.5 (and in some earlier kernel versions
/// where the fix has been backported).  In earlier kernel versions, it was possible to place an
/// unlimited number of file descriptors in flight by sending each file descriptor with
/// `sendmsg(2)` and then closing the file descriptor so that it was not accounted against the
/// `RLIMIT_NOFILE` resource limit.
pub const NEG_ETOOMANYREFS: i32 = -ETOOMANYREFS;
/// The file quota system is confused because there are too many users.
pub const NEG_EUSERS: i32 = -EUSERS;
/// The user's disk quota was exceeded.
pub const NEG_EDQUOT: i32 = -EDQUOT;
/// Stale NFS file handle.
///
/// This indicates an internal confusion in the NFS system, which is due to file system
/// rearrangements on the server host.
/// Repairing this condition usually requires unmounting and remounting the NFS file system on the
/// local host.
pub const NEG_ESTALE: i32 = -ESTALE;
/// Operation not supported
pub const NEG_ENOTSUP: i32 = -ENOTSUP;
/// No medium (in tape drive)
pub const NEG_ENOMEDIUM: i32 = -ENOMEDIUM;
/// While decoding a multibyte character the function came along an invalid or an incomplete
/// sequence of bytes or the given wide character is invalid.
pub const NEG_EILSEQ: i32 = -EILSEQ;
/// Value too large for defined data type
pub const NEG_EOVERFLOW: i32 = -EOVERFLOW;
/// Interrupted system call should be restarted
pub const NEG_ERESTART: i32 = -ERESTART;
/// Streams pipe error
pub const NEG_ESTRPIPE: i32 = -ESTRPIPE;
/// Structure needs cleaning
pub const NEG_EUCLEAN: i32 = -EUCLEAN;
/// Not a XENIX named type file
pub const NEG_ENOTNAM: i32 = -ENOTNAM;
/// No XENIX semaphores available
pub const NEG_ENAVAIL: i32 = -ENAVAIL;
/// Is a named type file
pub const NEG_EISNAM: i32 = -EISNAM;
/// Remote I/O error
pub const NEG_EREMOTEIO: i32 = -EREMOTEIO;
/// Wrong medium type
pub const NEG_EMEDIUMTYPE: i32 = -EMEDIUMTYPE;
/// Operation canceled
pub const NEG_ECANCELED: i32 = -ECANCELED;
/// Required key not available
pub const NEG_ENOKEY: i32 = -ENOKEY;
/// Key has expired
pub const NEG_EKEYEXPIRED: i32 = -EKEYEXPIRED;
/// Key has been revoked
pub const NEG_EKEYREVOKED: i32 = -EKEYREVOKED;
/// Key was rejected by service
pub const NEG_EKEYREJECTED: i32 = -EKEYREJECTED;
/// Owner died
pub const NEG_EOWNERDEAD: i32 = -EOWNERDEAD;
/// State not recoverable
pub const NEG_ENOTRECOVERABLE: i32 = -ENOTRECOVERABLE;
/// Operation not possible due to RF-kill
pub const NEG_ERFKILL: i32 = -ERFKILL;
/// Memory page has hardware error
pub const NEG_EHWPOISON: i32 = -EHWPOISON;

/// Standard errno values
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[repr(i32)]
pub enum StandardErrno {
    /// No error.  Successful operation.
    #[error("No error.  Successful operation.")]
    Success = SUCCESS,
    /// Operation not permitted
    #[error("Operation not permitted")]
    PermissionDenied = EPERM,
    /// No such file or directory
    #[error("No such file or directory")]
    NoSuchFileOrDirectory = ENOENT,
    /// No such process
    #[error("No such process")]
    NoSuchProcess = ESRCH,
    /// Interrupted system call
    #[error("Interrupted system call")]
    Interrupted = EINTR,
    /// I/O error
    #[error("I/O error")]
    Io = EIO,
    /// No such device or address
    #[error("No such device or address")]
    NoSuchDeviceOrAddress = ENXIO,
    /// Argument list too long
    #[error("Argument list too long")]
    TooBig = E2BIG,
    /// Exec format error
    #[error("Exec format error")]
    ExecFormat = ENOEXEC,
    /// Bad file number
    #[error("Bad file number")]
    BadFileNumber = EBADF,
    /// No child processes
    #[error("No child processes")]
    NoChildProcesses = ECHILD,
    /// Try again
    #[error("Try again")]
    TryAgain = EAGAIN,
    /// No memory available
    #[error("No memory available")]
    NoMemory = ENOMEM,
    /// Access denied
    #[error("Access denied")]
    AccessDenied = EACCES,
    /// Bad address
    #[error("Bad address")]
    BadAddress = EFAULT,
    /// Block device required
    #[error("Block device required")]
    BlockDeviceRequired = ENOTBLK,
    /// Device or resource busy
    #[error("Device or resource busy")]
    Busy = EBUSY,
    /// File exists
    #[error("File exists")]
    FileExists = EEXIST,
    /// Cross-device link
    #[error("Cross-device link")]
    CrossDeviceLink = EXDEV,
    /// No such device
    #[error("No such device")]
    NoSuchDevice = ENODEV,
    /// Not a directory
    #[error("Not a directory")]
    NotADirectory = ENOTDIR,
    /// Is a directory
    #[error("Is a directory")]
    IsADirectory = EISDIR,
    /// Invalid argument
    #[error("Invalid argument")]
    InvalidArgument = EINVAL,
    /// File table overflow
    #[error("File table overflow")]
    FileTableOverflow = ENFILE,
    /// Too many open files
    #[error("Too many open files")]
    TooManyOpenFiles = EMFILE,
    /// Not a tty
    #[error("Not a tty")]
    NotATty = ENOTTY,
    /// Text file busy
    #[error("Text file busy")]
    TextFileBusy = ETXTBSY,
    /// File too large
    #[error("File too large")]
    FileTooLarge = EFBIG,
    /// No space left on a device
    #[error("No space left on device")]
    NoSpaceLeftOnDevice = ENOSPC,
    /// Illegal seek
    #[error("Illegal seek")]
    IllegalSeek = ESPIPE,
    /// Read-only file system
    #[error("Read-only file system")]
    ReadOnlyFileSystem = EROFS,
    /// Too many links
    #[error("Too many links")]
    TooManyLinks = EMLINK,
    /// Broken pipe
    #[error("Broken pipe")]
    BrokenPipe = EPIPE,
    /// Numerical argument out of domain
    #[error("Numerical argument out of domain")]
    NumberOutOfDomain = EDOM,
    /// Result too large
    #[error("Result too large")]
    ResultTooLarge = ERANGE,
    /// No message of desired type
    #[error("No message of desired type")]
    NoMessage = ENOMSG,
    /// Identifier removed
    #[error("Identifier removed")]
    IdentifierRemoved = EIDRM,
    /// Channel number out of range
    #[error("Channel number out of range")]
    ChannelNumberOutOfRange = ECHRNG,
    /// Level 2 not synchronized
    #[error("Level 2 not synchronized")]
    Level2NotSynchronized = EL2NSYNC,
    /// Level 3 halted
    #[error("Level 3 halted")]
    Level3Halted = EL3HLT,
    /// Level 3 reset
    #[error("Level 3 reset")]
    Level3Reset = EL3RST,
    /// Link number out of range
    #[error("Link number out of range")]
    LinkNumberOutOfRange = ELNRNG,
    /// Protocol driver not attached
    #[error("Protocol driver not attached")]
    ProtocolDriverNotAttached = EUNATCH,
    /// No CSI structure available
    #[error("No CSI structure available")]
    NoCsiStructureAvailable = ENOCSI,
    /// Level 2 halted
    #[error("Level 2 halted")]
    Level2Halted = EL2HLT,
    /// Deadlock condition
    #[error("Deadlock condition")]
    Deadlock = EDEADLK,
    /// No record locks available
    #[error("No record locks available")]
    NoRecordLocksAvailable = ENOLCK,
    /// Invalid exchange
    #[error("Invalid exchange")]
    InvalidExchange = EBADE,
    /// Invalid request descriptor
    #[error("Invalid request descriptor")]
    InvalidRequestDescriptor = EBADR,
    /// Exchange full
    #[error("Exchange full")]
    ExchangeFull = EXFULL,
    /// No anode
    #[error("No anode")]
    NoAnode = ENOANO,
    /// Invalid request code
    #[error("Invalid request code")]
    InvalidRequestCode = EBADRQC,
    /// Invalid slot
    #[error("Invalid slot")]
    InvalidSlot = EBADSLT,
    /// Bad font file format
    #[error("Bad font file format")]
    BadFontFileFormat = EBFONT,
    /// Device not a stream
    #[error("Device not a stream")]
    DeviceNotAStream = ENOSTR,
    /// No data available
    #[error("No data available")]
    NoDataAvailable = ENODATA,
    /// Timer expired
    #[error("Timer expired")]
    TimerExpired = ETIME,
    /// Out of streams resources
    #[error("Out of streams resources")]
    OutOfStreamsResources = ENOSR,
    /// Machine is not on the network
    #[error("Machine is not on the network")]
    MachineNotOnTheNetwork = ENONET,
    /// Package not installed
    #[error("Package not installed")]
    PackageNotInstalled = ENOPKG,
    /// The object is remote
    #[error("The object is remote")]
    ObjectIsRemote = EREMOTE,
    /// The link has been severed
    #[error("The link has been severed")]
    LinkSevered = ENOLINK,
    /// Advertise error
    #[error("Advertise error")]
    AdvertiseError = EADV,
    /// Srmount error
    #[error("Srmount error")]
    SrmountError = ESRMNT,
    /// Communication error on send
    #[error("Communication error on send")]
    CommunicationErrorOnSend = ECOMM,
    /// Protocol error
    #[error("Protocol error")]
    ProtocolError = EPROTO,
    /// Multihop attempted
    #[error("Multihop attempted")]
    MultihopAttempted = EMULTIHOP,
    /// RFS specific error
    #[error("RFS specific error")]
    RfsSpecific = EDOTDOT,
    /// Trying to read an unreadable message
    #[error("Trying to read unreadable message")]
    TryingToReadUnreadableMessage = EBADMSG,
    /// Given log name not unique
    #[error("Given log name not unique")]
    GivenLogNameNotUnique = ENOTUNIQ,
    /// f.d. invalid for this operation
    #[error("f.d. invalid for this operation")]
    FdInvalidForThisOperation = EBADFD,
    /// Remote address changed
    #[error("Remote address changed")]
    RemoteAddressChanged = EREMCHG,
    /// Can't access a necessary shared library
    #[error("Can't access a needed shared library")]
    CantAccessNeededSharedLibrary = ELIBACC,
    /// Accessing a corrupted shared library
    #[error("Accessing a corrupted shared library")]
    AccessingCorruptedSharedLibrary = ELIBBAD,
    /// .lib section in a.out corrupted
    #[error(".lib section in a.out corrupted")]
    LibSectionInAOutCorrupted = ELIBSCN,
    /// Attempting to link in too many libs
    #[error("Attempting to link in too many libs")]
    AttemptingToLinkInTooManyLibs = ELIBMAX,
    /// Attempting to exec a shared library
    #[error("Attempting to exec a shared library")]
    AttemptingToExecASharedLibrary = ELIBEXEC,
    /// Function is not implemented
    #[error("Function not implemented")]
    FunctionNotImplemented = ENOSYS,
    /// Directory is not empty
    #[error("Directory not empty")]
    DirectoryNotEmpty = ENOTEMPTY,
    /// File or path name too long
    #[error("File or path name too long")]
    FileOrPathNameTooLong = ENAMETOOLONG,
    /// Too many symbolic links
    #[error("Too many symbolic links")]
    TooManySymbolicLinks = ELOOP,
    /// Protocol family is not supported
    #[error("Protocol family not supported")]
    ProtocolFamilyNotSupported = EPFNOSUPPORT,
    /// Connection reset by peer
    #[error("Connection reset by peer")]
    ConnectionResetByPeer = ECONNRESET,
    /// No buffer space available
    #[error("No buffer space available")]
    NoBufferSpaceAvailable = ENOBUFS,
    /// Address family not supported by protocol family
    #[error("Address family not supported by protocol family")]
    AddressFamilyNotSupportedByProtocolFamily = EAFNOSUPPORT,
    /// Protocol wrong type for socket
    #[error("Protocol wrong type for socket")]
    ProtocolWrongTypeForSocket = EPROTOTYPE,
    /// Socket operation on non-socket
    #[error("Socket operation on non-socket")]
    SocketOperationOnNonSocket = ENOTSOCK,
    /// Protocol not available
    #[error("Protocol not available")]
    ProtocolNotAvailable = ENOPROTOOPT,
    /// Can't send after socket shutdown
    #[error("Can't send after socket shutdown")]
    CantSendAfterSocketShutdown = ESHUTDOWN,
    /// Connection refused
    #[error("Connection refused")]
    ConnectionRefused = ECONNREFUSED,
    /// Address already in use
    #[error("Address already in use")]
    AddressAlreadyInUse = EADDRINUSE,
    /// Connection aborted
    #[error("Connection aborted")]
    ConnectionAborted = ECONNABORTED,
    /// Network is unreachable
    #[error("Network is unreachable")]
    NetworkIsUnreachable = ENETUNREACH,
    /// Network interface is not configured
    #[error("Network interface is not configured")]
    NetworkInterfaceNotConfigured = ENETDOWN,
    /// Connection timed out
    #[error("Connection timed out")]
    ConnectionTimedOut = ETIMEDOUT,
    /// Host is down
    #[error("Host is down")]
    HostIsDown = EHOSTDOWN,
    /// Host is unreachable
    #[error("Host is unreachable")]
    HostIsUnreachable = EHOSTUNREACH,
    /// Operation now in progress
    #[error("Operation now in progress")]
    InProgress = EINPROGRESS,
    /// Operation already in progress
    #[error("Operation already in progress")]
    AlreadyInProgress = EALREADY,
    /// Destination address required
    #[error("Destination address required")]
    DestinationAddressRequired = EDESTADDRREQ,
    /// Message too long
    #[error("Message too long")]
    MessageTooLong = EMSGSIZE,
    /// Unknown protocol
    #[error("Unknown protocol")]
    UnknownProtocol = EPROTONOSUPPORT,
    /// Socket type is not supported
    #[error("Socket type not supported")]
    SocketTypeNotSupported = ESOCKTNOSUPPORT,
    /// Address not available
    #[error("Address not available")]
    AddressNotAvailable = EADDRNOTAVAIL,
    /// Network dropped connection on reset
    #[error("Network dropped connection on reset")]
    NetworkDroppedConnectionOnReset = ENETRESET,
    /// Socket is already connected
    #[error("Socket is already connected")]
    SocketIsAlreadyConnected = EISCONN,
    /// Socket is not connected
    #[error("Socket is not connected")]
    SocketIsNotConnected = ENOTCONN,
    /// Too many references: cannot splice
    #[error("Too many references: cannot splice")]
    TooManyReferences = ETOOMANYREFS,
    /// The file quota system is confused because there are too many users.
    #[error("The file quota system is confused because there are too many users.")]
    TooManyUsers = EUSERS,
    /// The user's disk quota was exceeded.
    #[error("The user's disk quota was exceeded.")]
    DiskQuotaExceeded = EDQUOT,
    /// Stale NFS file handle
    #[error("Stale NFS file handle")]
    StaleNfsFileHandle = ESTALE,
    /// Operation not supported
    #[error("Operation not supported")]
    NotSupported = ENOTSUP,
    /// No medium (in tape drive)
    #[error("No medium (in tape drive)")]
    NoMedium = ENOMEDIUM,
    /// While decoding a multibyte character the function came along an invalid or an incomplete
    /// sequence of bytes or the given wide character is invalid.
    #[error(
        "While decoding a multibyte character the function came along an invalid or an incomplete sequence of bytes or the given wide character is invalid."
    )]
    IllegalSequence = EILSEQ,
    /// Value too large for defined data type
    #[error("Value too large for defined data type")]
    Overflow = EOVERFLOW,
    /// Interrupted system call should be restarted
    #[error("Interrupted system call should be restarted")]
    Restart = ERESTART,
    /// Streams pipe error
    #[error("Streams pipe error")]
    StreamsPipe = ESTRPIPE,
    /// Structure needs cleaning
    #[error("Structure needs cleaning")]
    StructureNeedsCleaning = EUCLEAN,
    /// Not a XENIX named type file
    #[error("Not a XENIX named type file")]
    NotAXenixNamedTypeFile = ENOTNAM,
    /// No XENIX semaphores available
    #[error("No XENIX semaphores available")]
    NoXenixSemaphoresAvailable = ENAVAIL,
    /// Is a named type file
    #[error("Is a named type file")]
    IsANamedTypeFile = EISNAM,
    /// Remote I/O error
    #[error("Remote I/O error")]
    RemoteIo = EREMOTEIO,
    /// Wrong medium type
    #[error("Wrong medium type")]
    WrongMediumType = EMEDIUMTYPE,
    /// Operation canceled
    #[error("Operation canceled")]
    Canceled = ECANCELED,
    /// Required key not available
    #[error("Required key not available")]
    RequiredKeyNotAvailable = ENOKEY,
    /// Key has expired
    #[error("Key has expired")]
    KeyExpired = EKEYEXPIRED,
    /// Key has been revoked
    #[error("Key has been revoked")]
    KeyRevoked = EKEYREVOKED,
    /// Key was rejected by service
    #[error("Key was rejected by service")]
    KeyRejected = EKEYREJECTED,
    /// Owner died
    #[error("Owner died")]
    OwnerDied = EOWNERDEAD,
    /// State not recoverable
    #[error("State not recoverable")]
    StateNotRecoverable = ENOTRECOVERABLE,
    /// Operation not possible due to RF-kill
    #[error("Operation not possible due to RF-kill")]
    RfKill = ERFKILL,
    /// Memory page has hardware error
    #[error("Memory page has hardware error")]
    HardwarePoison = EHWPOISON,

    /// (negative) Operation not permitted
    #[error("(negative) Operation not permitted")]
    PermissionDeniedNeg = -EPERM,
    /// (negative) No such file or directory
    #[error("(negative) No such file or directory")]
    NoSuchFileOrDirectoryNeg = -ENOENT,
    /// (negative) No such process
    #[error("(negative) No such process")]
    NoSuchProcessNeg = -ESRCH,
    /// (negative) Interrupted system call
    #[error("(negative) Interrupted system call")]
    InterruptedNeg = -EINTR,
    /// (negative) I/O error
    #[error("(negative) I/O error")]
    IoNeg = -EIO,
    /// (negative) No such device or address
    #[error("(negative) No such device or address")]
    NoSuchDeviceOrAddressNeg = -ENXIO,
    /// (negative) Argument list too long
    #[error("(negative) Argument list too long")]
    TooBigNeg = -E2BIG,
    /// (negative) Exec format error
    #[error("(negative) Exec format error")]
    ExecFormatNeg = -ENOEXEC,
    /// (negative) Bad file number
    #[error("(negative) Bad file number")]
    BadFileNumberNeg = -EBADF,
    /// (negative) No child processes
    #[error("(negative) No child processes")]
    NoChildProcessesNeg = -ECHILD,
    /// (negative) Try again
    #[error("(negative) Try again")]
    TryAgainNeg = -EAGAIN,
    /// (negative) No memory available
    #[error("(negative) No memory available")]
    NoMemoryNeg = -ENOMEM,
    /// (negative) Access denied
    #[error("(negative) Access denied")]
    AccessDeniedNeg = -EACCES,
    /// (negative) Bad address
    #[error("(negative) Bad address")]
    BadAddressNeg = -EFAULT,
    /// (negative) Block device required
    #[error("(negative) Block device required")]
    BlockDeviceRequiredNeg = -ENOTBLK,
    /// (negative) Device or resource busy
    #[error("(negative) Device or resource busy")]
    BusyNeg = -EBUSY,
    /// (negative) File exists
    #[error("(negative) File exists")]
    FileExistsNeg = -EEXIST,
    /// (negative) Cross-device link
    #[error("(negative) Cross-device link")]
    CrossDeviceLinkNeg = -EXDEV,
    /// (negative) No such device
    #[error("(negative) No such device")]
    NoSuchDeviceNeg = -ENODEV,
    /// (negative) Not a directory
    #[error("(negative) Not a directory")]
    NotADirectoryNeg = -ENOTDIR,
    /// (negative) Is a directory
    #[error("(negative) Is a directory")]
    IsADirectoryNeg = -EISDIR,
    /// (negative) Invalid argument
    #[error("(negative) Invalid argument")]
    InvalidArgumentNeg = -EINVAL,
    /// (negative) File table overflow
    #[error("(negative) File table overflow")]
    FileTableOverflowNeg = -ENFILE,
    /// (negative) Too many open files
    #[error("(negative) Too many open files")]
    TooManyOpenFilesNeg = -EMFILE,
    /// (negative) Not a tty
    #[error("(negative) Not a tty")]
    NotATtyNeg = -ENOTTY,
    /// (negative) Text file busy
    #[error("(negative) Text file busy")]
    TextFileBusyNeg = -ETXTBSY,
    /// (negative) File too large
    #[error("(negative) File too large")]
    FileTooLargeNeg = -EFBIG,
    /// (negative) No space left on a device
    #[error("(negative) No space left on device")]
    NoSpaceLeftOnDeviceNeg = -ENOSPC,
    /// (negative) Illegal seek
    #[error("(negative) Illegal seek")]
    IllegalSeekNeg = -ESPIPE,
    /// (negative) Read-only file system
    #[error("(negative) Read-only file system")]
    ReadOnlyFileSystemNeg = -EROFS,
    /// (negative) Too many links
    #[error("(negative) Too many links")]
    TooManyLinksNeg = -EMLINK,
    /// (negative) Broken pipe
    #[error("(negative) Broken pipe")]
    BrokenPipeNeg = -EPIPE,
    /// (negative) Numerical argument out of domain
    #[error("(negative) Numerical argument out of domain")]
    NumberOutOfDomainNeg = -EDOM,
    /// (negative) Result too large
    #[error("(negative) Result too large")]
    ResultTooLargeNeg = -ERANGE,
    /// (negative) No message of desired type
    #[error("(negative) No message of desired type")]
    NoMessageNeg = -ENOMSG,
    /// (negative) Identifier removed
    #[error("(negative) Identifier removed")]
    IdentifierRemovedNeg = -EIDRM,
    /// (negative) Channel number out of range
    #[error("(negative) Channel number out of range")]
    ChannelNumberOutOfRangeNeg = -ECHRNG,
    /// (negative) Level 2 not synchronized
    #[error("(negative) Level 2 not synchronized")]
    Level2NotSynchronizedNeg = -EL2NSYNC,
    /// (negative) Level 3 halted
    #[error("(negative) Level 3 halted")]
    Level3HaltedNeg = -EL3HLT,
    /// (negative) Level 3 reset
    #[error("(negative) Level 3 reset")]
    Level3ResetNeg = -EL3RST,
    /// (negative) Link number out of range
    #[error("(negative) Link number out of range")]
    LinkNumberOutOfRangeNeg = -ELNRNG,
    /// (negative) Protocol driver not attached
    #[error("(negative) Protocol driver not attached")]
    ProtocolDriverNotAttachedNeg = -EUNATCH,
    /// (negative) No CSI structure available
    #[error("(negative) No CSI structure available")]
    NoCsiStructureAvailableNeg = -ENOCSI,
    /// (negative) Level 2 halted
    #[error("(negative) Level 2 halted")]
    Level2HaltedNeg = -EL2HLT,
    /// (negative) Deadlock condition
    #[error("(negative) Deadlock condition")]
    DeadlockNeg = -EDEADLK,
    /// (negative) No record locks available
    #[error("(negative) No record locks available")]
    NoRecordLocksAvailableNeg = -ENOLCK,
    /// (negative) Invalid exchange
    #[error("(negative) Invalid exchange")]
    InvalidExchangeNeg = -EBADE,
    /// (negative) Invalid request descriptor
    #[error("(negative) Invalid request descriptor")]
    InvalidRequestDescriptorNeg = -EBADR,
    /// (negative) Exchange full
    #[error("(negative) Exchange full")]
    ExchangeFullNeg = -EXFULL,
    /// (negative) No anode
    #[error("(negative) No anode")]
    NoAnodeNeg = -ENOANO,
    /// (negative) Invalid request code
    #[error("(negative) Invalid request code")]
    InvalidRequestCodeNeg = -EBADRQC,
    /// (negative) Invalid slot
    #[error("(negative) Invalid slot")]
    InvalidSlotNeg = -EBADSLT,
    /// (negative) Bad font file format
    #[error("(negative) Bad font file format")]
    BadFontFileFormatNeg = -EBFONT,
    /// (negative) Device not a stream
    #[error("(negative) Device not a stream")]
    DeviceNotAStreamNeg = -ENOSTR,
    /// (negative) No data available
    #[error("(negative) No data available")]
    NoDataAvailableNeg = -ENODATA,
    /// (negative) Timer expired
    #[error("(negative) Timer expired")]
    TimerExpiredNeg = -ETIME,
    /// (negative) Out of streams resources
    #[error("(negative) Out of streams resources")]
    OutOfStreamsResourcesNeg = -ENOSR,
    /// (negative) Machine is not on the network
    #[error("(negative) Machine is not on the network")]
    MachineNotOnTheNetworkNeg = -ENONET,
    /// (negative) Package not installed
    #[error("(negative) Package not installed")]
    PackageNotInstalledNeg = -ENOPKG,
    /// (negative) The object is remote
    #[error("(negative) The object is remote")]
    ObjectIsRemoteNeg = -EREMOTE,
    /// (negative) The link has been severed
    #[error("(negative) The link has been severed")]
    LinkSeveredNeg = -ENOLINK,
    /// (negative) Advertise error
    #[error("(negative) Advertise error")]
    AdvertiseErrorNeg = -EADV,
    /// (negative) Srmount error
    #[error("(negative) Srmount error")]
    SrmountErrorNeg = -ESRMNT,
    /// (negative) Communication error on send
    #[error("(negative) Communication error on send")]
    CommunicationErrorOnSendNeg = -ECOMM,
    /// (negative) Protocol error
    #[error("(negative) Protocol error")]
    ProtocolErrorNeg = -EPROTO,
    /// (negative) Multihop attempted
    #[error("(negative) Multihop attempted")]
    MultihopAttemptedNeg = -EMULTIHOP,
    /// (negative) RFS specific error
    #[error("(negative) RFS specific error")]
    RfsSpecificNeg = -EDOTDOT,
    /// (negative) Trying to read an unreadable message
    #[error("(negative) Trying to read unreadable message")]
    TryingToReadUnreadableMessageNeg = -EBADMSG,
    /// (negative) Given log name not unique
    #[error("(negative) Given log name not unique")]
    GivenLogNameNotUniqueNeg = -ENOTUNIQ,
    /// (negative) f.d. invalid for this operation
    #[error("(negative) f.d. invalid for this operation")]
    FdInvalidForThisOperationNeg = -EBADFD,
    /// (negative) Remote address changed
    #[error("(negative) Remote address changed")]
    RemoteAddressChangedNeg = -EREMCHG,
    /// (negative) Can't access a necessary shared library
    #[error("(negative) Can't access a needed shared library")]
    CantAccessNeededSharedLibraryNeg = -ELIBACC,
    /// (negative) Accessing a corrupted shared library
    #[error("(negative) Accessing a corrupted shared library")]
    AccessingCorruptedSharedLibraryNeg = -ELIBBAD,
    /// (negative) .lib section in a.out corrupted
    #[error("(negative) .lib section in a.out corrupted")]
    LibSectionInAOutCorruptedNeg = -ELIBSCN,
    /// (negative) Attempting to link in too many libs
    #[error("(negative) Attempting to link in too many libs")]
    AttemptingToLinkInTooManyLibsNeg = -ELIBMAX,
    /// (negative) Attempting to exec a shared library
    #[error("(negative) Attempting to exec a shared library")]
    AttemptingToExecASharedLibraryNeg = -ELIBEXEC,
    /// (negative) Function is not implemented
    #[error("(negative) Function not implemented")]
    FunctionNotImplementedNeg = -ENOSYS,
    /// (negative) Directory is not empty
    #[error("(negative) Directory not empty")]
    DirectoryNotEmptyNeg = -ENOTEMPTY,
    /// (negative) File or path name too long
    #[error("(negative) File or path name too long")]
    FileOrPathNameTooLongNeg = -ENAMETOOLONG,
    /// (negative) Too many symbolic links
    #[error("(negative) Too many symbolic links")]
    TooManySymbolicLinksNeg = -ELOOP,
    /// (negative) Protocol family is not supported
    #[error("(negative) Protocol family not supported")]
    ProtocolFamilyNotSupportedNeg = -EPFNOSUPPORT,
    /// (negative) Connection reset by peer
    #[error("(negative) Connection reset by peer")]
    ConnectionResetByPeerNeg = -ECONNRESET,
    /// (negative) No buffer space available
    #[error("(negative) No buffer space available")]
    NoBufferSpaceAvailableNeg = -ENOBUFS,
    /// (negative) Address family not supported by protocol family
    #[error("(negative) Address family not supported by protocol family")]
    AddressFamilyNotSupportedByProtocolFamilyNeg = -EAFNOSUPPORT,
    /// (negative) Protocol wrong type for socket
    #[error("(negative) Protocol wrong type for socket")]
    ProtocolWrongTypeForSocketNeg = -EPROTOTYPE,
    /// (negative) Socket operation on non-socket
    #[error("(negative) Socket operation on non-socket")]
    SocketOperationOnNonSocketNeg = -ENOTSOCK,
    /// (negative) Protocol not available
    #[error("(negative) Protocol not available")]
    ProtocolNotAvailableNeg = -ENOPROTOOPT,
    /// (negative) Can't send after socket shutdown
    #[error("(negative) Can't send after socket shutdown")]
    CantSendAfterSocketShutdownNeg = -ESHUTDOWN,
    /// (negative) Connection refused
    #[error("(negative) Connection refused")]
    ConnectionRefusedNeg = -ECONNREFUSED,
    /// (negative) Address already in use
    #[error("(negative) Address already in use")]
    AddressAlreadyInUseNeg = -EADDRINUSE,
    /// (negative) Connection aborted
    #[error("(negative) Connection aborted")]
    ConnectionAbortedNeg = -ECONNABORTED,
    /// (negative) Network is unreachable
    #[error("(negative) Network is unreachable")]
    NetworkIsUnreachableNeg = -ENETUNREACH,
    /// (negative) Network interface is not configured
    #[error("(negative) Network interface is not configured")]
    NetworkInterfaceNotConfiguredNeg = -ENETDOWN,
    /// (negative) Connection timed out
    #[error("(negative) Connection timed out")]
    ConnectionTimedOutNeg = -ETIMEDOUT,
    /// (negative) Host is down
    #[error("(negative) Host is down")]
    HostIsDownNeg = -EHOSTDOWN,
    /// (negative) Host is unreachable
    #[error("(negative) Host is unreachable")]
    HostIsUnreachableNeg = -EHOSTUNREACH,
    /// (negative) Operation now in progress
    #[error("(negative) Operation now in progress")]
    InProgressNeg = -EINPROGRESS,
    /// (negative) Operation already in progress
    #[error("(negative) Operation already in progress")]
    AlreadyInProgressNeg = -EALREADY,
    /// (negative) Destination address required
    #[error("(negative) Destination address required")]
    DestinationAddressRequiredNeg = -EDESTADDRREQ,
    /// (negative) Message too long
    #[error("(negative) Message too long")]
    MessageTooLongNeg = -EMSGSIZE,
    /// (negative) Unknown protocol
    #[error("(negative) Unknown protocol")]
    UnknownProtocolNeg = -EPROTONOSUPPORT,
    /// (negative) Socket type is not supported
    #[error("(negative) Socket type not supported")]
    SocketTypeNotSupportedNeg = -ESOCKTNOSUPPORT,
    /// (negative) Address not available
    #[error("(negative) Address not available")]
    AddressNotAvailableNeg = -EADDRNOTAVAIL,
    /// (negative) Network dropped connection on reset
    #[error("(negative) Network dropped connection on reset")]
    NetworkDroppedConnectionOnResetNeg = -ENETRESET,
    /// (negative) Socket is already connected
    #[error("(negative) Socket is already connected")]
    SocketIsAlreadyConnectedNeg = -EISCONN,
    /// (negative) Socket is not connected
    #[error("(negative) Socket is not connected")]
    SocketIsNotConnectedNeg = -ENOTCONN,
    /// (negative) Too many references: cannot splice
    #[error("(negative) Too many references: cannot splice")]
    TooManyReferencesNeg = -ETOOMANYREFS,
    /// (negative) The file quota system is confused because there are too many users.
    #[error("(negative) The file quota system is confused because there are too many users.")]
    TooManyUsersNeg = -EUSERS,
    /// (negative) The user's disk quota was exceeded.
    #[error("(negative) The user's disk quota was exceeded.")]
    DiskQuotaExceededNeg = -EDQUOT,
    /// (negative) Stale NFS file handle
    #[error("(negative) Stale NFS file handle")]
    StaleNfsFileHandleNeg = -ESTALE,
    /// (negative) Operation not supported
    #[error("(negative) Operation not supported")]
    NotSupportedNeg = -ENOTSUP,
    /// (negative) No medium (in tape drive)
    #[error("(negative) No medium (in tape drive)")]
    NoMediumNeg = -ENOMEDIUM,
    /// (negative)
    /// While decoding a multibyte character the function came along an invalid or an incomplete
    /// sequence of bytes or the given wide character is invalid.
    #[error(
        "(negative) While decoding a multibyte character the function came along an invalid or an incomplete sequence of bytes or the given wide character is invalid."
    )]
    IllegalSequenceNeg = -EILSEQ,
    /// (negative) Value too large for defined data type
    #[error("(negative) Value too large for defined data type")]
    OverflowNeg = -EOVERFLOW,
    /// (negative) Interrupted system call should be restarted
    #[error("(negative) Interrupted system call should be restarted")]
    RestartNeg = -ERESTART,
    /// (negative) Streams pipe error
    #[error("(negative) Streams pipe error")]
    StreamsPipeNeg = -ESTRPIPE,
    /// (negative) Structure needs cleaning
    #[error("(negative) Structure needs cleaning")]
    StructureNeedsCleaningNeg = -EUCLEAN,
    /// (negative) Not a XENIX named type file
    #[error("(negative) Not a XENIX named type file")]
    NotAXenixNamedTypeFileNeg = -ENOTNAM,
    /// (negative) No XENIX semaphores available
    #[error("(negative) No XENIX semaphores available")]
    NoXenixSemaphoresAvailableNeg = -ENAVAIL,
    /// (negative) Is a named type file
    #[error("(negative) Is a named type file")]
    IsANamedTypeFileNeg = -EISNAM,
    /// (negative) Remote I/O error
    #[error("(negative) Remote I/O error")]
    RemoteIoNeg = -EREMOTEIO,
    /// (negative) Wrong medium type
    #[error("(negative) Wrong medium type")]
    WrongMediumTypeNeg = -EMEDIUMTYPE,
    /// (negative) Operation canceled
    #[error("(negative) Operation canceled")]
    CanceledNeg = -ECANCELED,
    /// (negative) Required key not available
    #[error("(negative) Required key not available")]
    RequiredKeyNotAvailableNeg = -ENOKEY,
    /// (negative) Key has expired
    #[error("(negative) Key has expired")]
    KeyExpiredNeg = -EKEYEXPIRED,
    /// (negative) Key has been revoked
    #[error("(negative) Key has been revoked")]
    KeyRevokedNeg = -EKEYREVOKED,
    /// (negative) Key was rejected by service
    #[error("(negative) Key was rejected by service")]
    KeyRejectedNeg = -EKEYREJECTED,
    /// (negative) Owner died
    #[error("(negative) Owner died")]
    OwnerDiedNeg = -EOWNERDEAD,
    /// (negative) State not recoverable
    #[error("(negative) State not recoverable")]
    StateNotRecoverableNeg = -ENOTRECOVERABLE,
    /// (negative) Operation not possible due to RF-kill
    #[error("(negative) Operation not possible due to RF-kill")]
    RfKillNeg = -ERFKILL,
    /// (negative) Memory page has hardware error
    #[error("(negative) Memory page has hardware error")]
    HardwarePoisonNeg = -EHWPOISON,
}

impl StandardErrno {
    /// Get the `i32` value of a standard errno.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Parse an `i32` value into a `StandardErrno`.
    ///
    /// # Errors
    ///
    /// Returns the original `i32` value if it does not correspond to a standard errno.
    #[allow(clippy::too_many_lines)]
    pub const fn parse_i32(value: i32) -> Result<StandardErrno, i32> {
        #[allow(clippy::enum_glob_use)]
        use StandardErrno::*;
        match value {
            SUCCESS => Ok(Success),
            EPERM => Ok(PermissionDenied),
            ENOENT => Ok(NoSuchFileOrDirectory),
            ESRCH => Ok(NoSuchProcess),
            EINTR => Ok(Interrupted),
            EIO => Ok(Io),
            ENXIO => Ok(NoSuchDeviceOrAddress),
            E2BIG => Ok(TooBig),
            ENOEXEC => Ok(ExecFormat),
            EBADF => Ok(BadFileNumber),
            ECHILD => Ok(NoChildProcesses),
            EAGAIN => Ok(TryAgain),
            ENOMEM => Ok(NoMemory),
            EACCES => Ok(AccessDenied),
            EFAULT => Ok(BadAddress),
            ENOTBLK => Ok(BlockDeviceRequired),
            EBUSY => Ok(Busy),
            EEXIST => Ok(FileExists),
            EXDEV => Ok(CrossDeviceLink),
            ENODEV => Ok(NoSuchDevice),
            ENOTDIR => Ok(NotADirectory),
            EISDIR => Ok(IsADirectory),
            EINVAL => Ok(InvalidArgument),
            ENFILE => Ok(FileTableOverflow),
            EMFILE => Ok(TooManyOpenFiles),
            ENOTTY => Ok(NotATty),
            ETXTBSY => Ok(TextFileBusy),
            EFBIG => Ok(FileTooLarge),
            ENOSPC => Ok(NoSpaceLeftOnDevice),
            ESPIPE => Ok(IllegalSeek),
            EROFS => Ok(ReadOnlyFileSystem),
            EMLINK => Ok(TooManyLinks),
            EPIPE => Ok(BrokenPipe),
            EDOM => Ok(NumberOutOfDomain),
            ERANGE => Ok(ResultTooLarge),
            ENOMSG => Ok(NoMessage),
            EIDRM => Ok(IdentifierRemoved),
            ECHRNG => Ok(ChannelNumberOutOfRange),
            EL2NSYNC => Ok(Level2NotSynchronized),
            EL3HLT => Ok(Level3Halted),
            EL3RST => Ok(Level3Reset),
            ELNRNG => Ok(LinkNumberOutOfRange),
            EUNATCH => Ok(ProtocolDriverNotAttached),
            ENOCSI => Ok(NoCsiStructureAvailable),
            EL2HLT => Ok(Level2Halted),
            EDEADLK => Ok(Deadlock),
            ENOLCK => Ok(NoRecordLocksAvailable),
            EBADE => Ok(InvalidExchange),
            EBADR => Ok(InvalidRequestDescriptor),
            EXFULL => Ok(ExchangeFull),
            ENOANO => Ok(NoAnode),
            EBADRQC => Ok(InvalidRequestCode),
            EBADSLT => Ok(InvalidSlot),
            EBFONT => Ok(BadFontFileFormat),
            ENOSTR => Ok(DeviceNotAStream),
            ENODATA => Ok(NoDataAvailable),
            ETIME => Ok(TimerExpired),
            ENOSR => Ok(OutOfStreamsResources),
            ENONET => Ok(MachineNotOnTheNetwork),
            ENOPKG => Ok(PackageNotInstalled),
            EREMOTE => Ok(ObjectIsRemote),
            ENOLINK => Ok(LinkSevered),
            EADV => Ok(AdvertiseError),
            ESRMNT => Ok(SrmountError),
            ECOMM => Ok(CommunicationErrorOnSend),
            EPROTO => Ok(ProtocolError),
            EMULTIHOP => Ok(MultihopAttempted),
            EDOTDOT => Ok(RfsSpecific),
            EBADMSG => Ok(TryingToReadUnreadableMessage),
            ENOTUNIQ => Ok(GivenLogNameNotUnique),
            EBADFD => Ok(FdInvalidForThisOperation),
            EREMCHG => Ok(RemoteAddressChanged),
            ELIBACC => Ok(CantAccessNeededSharedLibrary),
            ELIBBAD => Ok(AccessingCorruptedSharedLibrary),
            ELIBSCN => Ok(LibSectionInAOutCorrupted),
            ELIBMAX => Ok(AttemptingToLinkInTooManyLibs),
            ELIBEXEC => Ok(AttemptingToExecASharedLibrary),
            ENOSYS => Ok(FunctionNotImplemented),
            ENOTEMPTY => Ok(DirectoryNotEmpty),
            ENAMETOOLONG => Ok(FileOrPathNameTooLong),
            ELOOP => Ok(TooManySymbolicLinks),
            EPFNOSUPPORT => Ok(ProtocolFamilyNotSupported),
            ECONNRESET => Ok(ConnectionResetByPeer),
            ENOBUFS => Ok(NoBufferSpaceAvailable),
            EAFNOSUPPORT => Ok(AddressFamilyNotSupportedByProtocolFamily),
            EPROTOTYPE => Ok(ProtocolWrongTypeForSocket),
            ENOTSOCK => Ok(SocketOperationOnNonSocket),
            ENOPROTOOPT => Ok(ProtocolNotAvailable),
            ESHUTDOWN => Ok(CantSendAfterSocketShutdown),
            ECONNREFUSED => Ok(ConnectionRefused),
            EADDRINUSE => Ok(AddressAlreadyInUse),
            ECONNABORTED => Ok(ConnectionAborted),
            ENETUNREACH => Ok(NetworkIsUnreachable),
            ENETDOWN => Ok(NetworkInterfaceNotConfigured),
            ETIMEDOUT => Ok(ConnectionTimedOut),
            EHOSTDOWN => Ok(HostIsDown),
            EHOSTUNREACH => Ok(HostIsUnreachable),
            EINPROGRESS => Ok(InProgress),
            EALREADY => Ok(AlreadyInProgress),
            EDESTADDRREQ => Ok(DestinationAddressRequired),
            EMSGSIZE => Ok(MessageTooLong),
            EPROTONOSUPPORT => Ok(UnknownProtocol),
            ESOCKTNOSUPPORT => Ok(SocketTypeNotSupported),
            EADDRNOTAVAIL => Ok(AddressNotAvailable),
            ENETRESET => Ok(NetworkDroppedConnectionOnReset),
            EISCONN => Ok(SocketIsAlreadyConnected),
            ENOTCONN => Ok(SocketIsNotConnected),
            ETOOMANYREFS => Ok(TooManyReferences),
            EUSERS => Ok(TooManyUsers),
            EDQUOT => Ok(DiskQuotaExceeded),
            ESTALE => Ok(StaleNfsFileHandle),
            ENOTSUP => Ok(NotSupported),
            ENOMEDIUM => Ok(NoMedium),
            EILSEQ => Ok(IllegalSequence),
            EOVERFLOW => Ok(Overflow),
            ERESTART => Ok(Restart),
            ESTRPIPE => Ok(StreamsPipe),
            EUCLEAN => Ok(StructureNeedsCleaning),
            ENOTNAM => Ok(NotAXenixNamedTypeFile),
            ENAVAIL => Ok(NoXenixSemaphoresAvailable),
            EISNAM => Ok(IsANamedTypeFile),
            EREMOTEIO => Ok(RemoteIo),
            EMEDIUMTYPE => Ok(WrongMediumType),
            ECANCELED => Ok(Canceled),
            ENOKEY => Ok(RequiredKeyNotAvailable),
            EKEYEXPIRED => Ok(KeyExpired),
            EKEYREVOKED => Ok(KeyRevoked),
            EKEYREJECTED => Ok(KeyRejected),
            EOWNERDEAD => Ok(OwnerDied),
            ENOTRECOVERABLE => Ok(StateNotRecoverable),
            ERFKILL => Ok(RfKill),
            EHWPOISON => Ok(HardwarePoison),

            NEG_EPERM => Ok(PermissionDeniedNeg),
            NEG_ENOENT => Ok(NoSuchFileOrDirectoryNeg),
            NEG_ESRCH => Ok(NoSuchProcessNeg),
            NEG_EINTR => Ok(InterruptedNeg),
            NEG_EIO => Ok(IoNeg),
            NEG_ENXIO => Ok(NoSuchDeviceOrAddressNeg),
            NEG_E2BIG => Ok(TooBigNeg),
            NEG_ENOEXEC => Ok(ExecFormatNeg),
            NEG_EBADF => Ok(BadFileNumberNeg),
            NEG_ECHILD => Ok(NoChildProcessesNeg),
            NEG_EAGAIN => Ok(TryAgainNeg),
            NEG_ENOMEM => Ok(NoMemoryNeg),
            NEG_EACCES => Ok(AccessDeniedNeg),
            NEG_EFAULT => Ok(BadAddressNeg),
            NEG_ENOTBLK => Ok(BlockDeviceRequiredNeg),
            NEG_EBUSY => Ok(BusyNeg),
            NEG_EEXIST => Ok(FileExistsNeg),
            NEG_EXDEV => Ok(CrossDeviceLinkNeg),
            NEG_ENODEV => Ok(NoSuchDeviceNeg),
            NEG_ENOTDIR => Ok(NotADirectoryNeg),
            NEG_EISDIR => Ok(IsADirectoryNeg),
            NEG_EINVAL => Ok(InvalidArgumentNeg),
            NEG_ENFILE => Ok(FileTableOverflowNeg),
            NEG_EMFILE => Ok(TooManyOpenFilesNeg),
            NEG_ENOTTY => Ok(NotATtyNeg),
            NEG_ETXTBSY => Ok(TextFileBusyNeg),
            NEG_EFBIG => Ok(FileTooLargeNeg),
            NEG_ENOSPC => Ok(NoSpaceLeftOnDeviceNeg),
            NEG_ESPIPE => Ok(IllegalSeekNeg),
            NEG_EROFS => Ok(ReadOnlyFileSystemNeg),
            NEG_EMLINK => Ok(TooManyLinksNeg),
            NEG_EPIPE => Ok(BrokenPipeNeg),
            NEG_EDOM => Ok(NumberOutOfDomainNeg),
            NEG_ERANGE => Ok(ResultTooLargeNeg),
            NEG_ENOMSG => Ok(NoMessageNeg),
            NEG_EIDRM => Ok(IdentifierRemovedNeg),
            NEG_ECHRNG => Ok(ChannelNumberOutOfRangeNeg),
            NEG_EL2NSYNC => Ok(Level2NotSynchronizedNeg),
            NEG_EL3HLT => Ok(Level3HaltedNeg),
            NEG_EL3RST => Ok(Level3ResetNeg),
            NEG_ELNRNG => Ok(LinkNumberOutOfRangeNeg),
            NEG_EUNATCH => Ok(ProtocolDriverNotAttachedNeg),
            NEG_ENOCSI => Ok(NoCsiStructureAvailableNeg),
            NEG_EL2HLT => Ok(Level2HaltedNeg),
            NEG_EDEADLK => Ok(DeadlockNeg),
            NEG_ENOLCK => Ok(NoRecordLocksAvailableNeg),
            NEG_EBADE => Ok(InvalidExchangeNeg),
            NEG_EBADR => Ok(InvalidRequestDescriptorNeg),
            NEG_EXFULL => Ok(ExchangeFullNeg),
            NEG_ENOANO => Ok(NoAnodeNeg),
            NEG_EBADRQC => Ok(InvalidRequestCodeNeg),
            NEG_EBADSLT => Ok(InvalidSlotNeg),
            NEG_EBFONT => Ok(BadFontFileFormatNeg),
            NEG_ENOSTR => Ok(DeviceNotAStreamNeg),
            NEG_ENODATA => Ok(NoDataAvailableNeg),
            NEG_ETIME => Ok(TimerExpiredNeg),
            NEG_ENOSR => Ok(OutOfStreamsResourcesNeg),
            NEG_ENONET => Ok(MachineNotOnTheNetworkNeg),
            NEG_ENOPKG => Ok(PackageNotInstalledNeg),
            NEG_EREMOTE => Ok(ObjectIsRemoteNeg),
            NEG_ENOLINK => Ok(LinkSeveredNeg),
            NEG_EADV => Ok(AdvertiseErrorNeg),
            NEG_ESRMNT => Ok(SrmountErrorNeg),
            NEG_ECOMM => Ok(CommunicationErrorOnSendNeg),
            NEG_EPROTO => Ok(ProtocolErrorNeg),
            NEG_EMULTIHOP => Ok(MultihopAttemptedNeg),
            NEG_EDOTDOT => Ok(RfsSpecificNeg),
            NEG_EBADMSG => Ok(TryingToReadUnreadableMessageNeg),
            NEG_ENOTUNIQ => Ok(GivenLogNameNotUniqueNeg),
            NEG_EBADFD => Ok(FdInvalidForThisOperationNeg),
            NEG_EREMCHG => Ok(RemoteAddressChangedNeg),
            NEG_ELIBACC => Ok(CantAccessNeededSharedLibraryNeg),
            NEG_ELIBBAD => Ok(AccessingCorruptedSharedLibraryNeg),
            NEG_ELIBSCN => Ok(LibSectionInAOutCorruptedNeg),
            NEG_ELIBMAX => Ok(AttemptingToLinkInTooManyLibsNeg),
            NEG_ELIBEXEC => Ok(AttemptingToExecASharedLibraryNeg),
            NEG_ENOSYS => Ok(FunctionNotImplementedNeg),
            NEG_ENOTEMPTY => Ok(DirectoryNotEmptyNeg),
            NEG_ENAMETOOLONG => Ok(FileOrPathNameTooLongNeg),
            NEG_ELOOP => Ok(TooManySymbolicLinksNeg),
            NEG_EPFNOSUPPORT => Ok(ProtocolFamilyNotSupportedNeg),
            NEG_ECONNRESET => Ok(ConnectionResetByPeerNeg),
            NEG_ENOBUFS => Ok(NoBufferSpaceAvailableNeg),
            NEG_EAFNOSUPPORT => Ok(AddressFamilyNotSupportedByProtocolFamilyNeg),
            NEG_EPROTOTYPE => Ok(ProtocolWrongTypeForSocketNeg),
            NEG_ENOTSOCK => Ok(SocketOperationOnNonSocketNeg),
            NEG_ENOPROTOOPT => Ok(ProtocolNotAvailableNeg),
            NEG_ESHUTDOWN => Ok(CantSendAfterSocketShutdownNeg),
            NEG_ECONNREFUSED => Ok(ConnectionRefusedNeg),
            NEG_EADDRINUSE => Ok(AddressAlreadyInUseNeg),
            NEG_ECONNABORTED => Ok(ConnectionAbortedNeg),
            NEG_ENETUNREACH => Ok(NetworkIsUnreachableNeg),
            NEG_ENETDOWN => Ok(NetworkInterfaceNotConfiguredNeg),
            NEG_ETIMEDOUT => Ok(ConnectionTimedOutNeg),
            NEG_EHOSTDOWN => Ok(HostIsDownNeg),
            NEG_EHOSTUNREACH => Ok(HostIsUnreachableNeg),
            NEG_EINPROGRESS => Ok(InProgressNeg),
            NEG_EALREADY => Ok(AlreadyInProgressNeg),
            NEG_EDESTADDRREQ => Ok(DestinationAddressRequiredNeg),
            NEG_EMSGSIZE => Ok(MessageTooLongNeg),
            NEG_EPROTONOSUPPORT => Ok(UnknownProtocolNeg),
            NEG_ESOCKTNOSUPPORT => Ok(SocketTypeNotSupportedNeg),
            NEG_EADDRNOTAVAIL => Ok(AddressNotAvailableNeg),
            NEG_ENETRESET => Ok(NetworkDroppedConnectionOnResetNeg),
            NEG_EISCONN => Ok(SocketIsAlreadyConnectedNeg),
            NEG_ENOTCONN => Ok(SocketIsNotConnectedNeg),
            NEG_ETOOMANYREFS => Ok(TooManyReferencesNeg),
            NEG_EUSERS => Ok(TooManyUsersNeg),
            NEG_EDQUOT => Ok(DiskQuotaExceededNeg),
            NEG_ESTALE => Ok(StaleNfsFileHandleNeg),
            NEG_ENOTSUP => Ok(NotSupportedNeg),
            NEG_ENOMEDIUM => Ok(NoMediumNeg),
            NEG_EILSEQ => Ok(IllegalSequenceNeg),
            NEG_EOVERFLOW => Ok(OverflowNeg),
            NEG_ERESTART => Ok(RestartNeg),
            NEG_ESTRPIPE => Ok(StreamsPipeNeg),
            NEG_EUCLEAN => Ok(StructureNeedsCleaningNeg),
            NEG_ENOTNAM => Ok(NotAXenixNamedTypeFileNeg),
            NEG_ENAVAIL => Ok(NoXenixSemaphoresAvailableNeg),
            NEG_EISNAM => Ok(IsANamedTypeFileNeg),
            NEG_EREMOTEIO => Ok(RemoteIoNeg),
            NEG_EMEDIUMTYPE => Ok(WrongMediumTypeNeg),
            NEG_ECANCELED => Ok(CanceledNeg),
            NEG_ENOKEY => Ok(RequiredKeyNotAvailableNeg),
            NEG_EKEYEXPIRED => Ok(KeyExpiredNeg),
            NEG_EKEYREVOKED => Ok(KeyRevokedNeg),
            NEG_EKEYREJECTED => Ok(KeyRejectedNeg),
            NEG_EOWNERDEAD => Ok(OwnerDiedNeg),
            NEG_ENOTRECOVERABLE => Ok(StateNotRecoverableNeg),
            NEG_ERFKILL => Ok(RfKillNeg),
            NEG_EHWPOISON => Ok(HardwarePoisonNeg),
            _ => Err(value),
        }
    }
}

/// Newtype wrapper around an errno value.
///
/// These are basically just `i32` values, but this type is used to make it clear that the value is
/// an errno.
#[must_use]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(transparent)]
pub struct Errno(pub i32);

impl From<i32> for Errno {
    fn from(value: i32) -> Self {
        Self(value)
    }
}

impl From<Errno> for i32 {
    fn from(value: Errno) -> i32 {
        value.0
    }
}

impl TryFrom<Errno> for StandardErrno {
    type Error = i32;

    fn try_from(value: Errno) -> Result<Self, Self::Error> {
        StandardErrno::parse_i32(value.0)
    }
}

impl From<StandardErrno> for Errno {
    fn from(value: StandardErrno) -> Self {
        Self(value as i32)
    }
}

/// An "errno" error
///
/// This enum attempts to map `i32` values to standard (both positive and negative) values as
/// defined in [`errno.h`].
///
/// The negative versions of the errors are commonly found in `C` code and often (but don't always)
/// map to the meaning of their positive counterparts.
/// Thus positive and negative values are kept in different arms of this enum.
/// I am aware that this is very awkward.
///
/// [`errno.h`]: https://man7.org/linux/man-pages/man3/errno.3.html
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[must_use]
pub enum ErrorCode {
    /// A standard errno value
    #[error(transparent)]
    Standard(StandardErrno),
    /// Any `i32` which does not map to a standard (positive or negative) Errno value
    #[error("Unknown (non-standard) errno: {0:?}")]
    Other(Errno),
}

impl ErrorCode {
    /// Parse an `i32` value into an `errno::Error`.
    pub const fn parse_i32(val: i32) -> ErrorCode {
        match StandardErrno::parse_i32(val) {
            Ok(standard) => ErrorCode::Standard(standard),
            Err(code) => ErrorCode::Other(Errno(code)),
        }
    }

    /// Parse an `Errno` value into an `errno::Error`.
    pub const fn parse_errno(val: Errno) -> ErrorCode {
        Self::parse_i32(val.0)
    }

    /// Parse a `T` value into an `errno::Error` where `T` is `Into<i32>`.
    ///
    /// Sadly, this function can't currently be `const`.
    pub fn parse<T>(val: T) -> ErrorCode
    where
        T: Into<i32>,
    {
        Self::parse_i32(val.into())
    }
}

#[cfg(test)]
mod tests {
    use super::{EHWPOISON, StandardErrno};

    /// Linux numbers its errors from 1 to `EHWPOISON`, except for two that it never assigned.
    #[test]
    fn every_linux_errno_is_known() {
        const UNASSIGNED: [i32; 2] = [41, 58];
        for value in -EHWPOISON..=EHWPOISON {
            match StandardErrno::parse_i32(value) {
                Ok(known) => assert_eq!(known.as_i32(), value),
                Err(_) => assert!(UNASSIGNED.contains(&value.abs()), "{value} is not known"),
            }
        }
    }
}
