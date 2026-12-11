# Tests ported from nfs4.0/servertests/st_access.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

_maxval = ACCESS4_DELETE | ACCESS4_EXECUTE | ACCESS4_EXTEND | \
          ACCESS4_LOOKUP | ACCESS4_MODIFY | ACCESS4_READ
_valid_access_ops   = [x for x in range(_maxval + 1) if (x & _maxval)==x]
_invalid_access_ops = [64, 65, 66, 127, 128, 129]

def _try_all_combos(t, c, path, forbid=0):
    baseops = c.use_obj(path)
    for i in _valid_access_ops:
        res = c.compound(baseops + [op.access(i)])
        check(res)
        supported = res.resarray[-1].switch.switch.supported
        access = res.resarray[-1].switch.switch.access
        # Must have "access" subset of "supported" subset of "i"
        if supported & ~i:
            t.fail("ACCESS4resok.supported = 0x%x "
                   "is not a subset of requested 0x%x" % (supported, i))
        if access & ~supported:
            t.fail("ACCESS4resok.acces = 0x%x is not a subset of "
                   "ACCESS4resok.supported = 0x%x" % (access, supported))
        if supported & forbid:
            t.fail("ACCESS4resok.supported = 0x%x "
                   "contains not meaningful bits 0x%x" %
                   (supported, supported & forbid))
        if access & forbid:
            t.fail("ACCESS4resok.access = 0x%x "
                   "contains not meaningful bits 0x%x" %
                   (access, forbid & access))

def _try_read(c, path):
    ops = c.use_obj(path)
    ops += [op.access(ACCESS4_READ)]
    res = c.compound(ops)
    check(res)

# RFC 8276 section 8.6 defines ACCESS4_XAREAD (0x40), ACCESS4_XAWRITE
# (0x80) and ACCESS4_XALIST (0x100) for NFSv4.2, so with minor version 2
# the first undefined bit is 0x200, and the invalid values move up to
# match.
_known_access_42 = 0x1ff
_invalid_access_ops_42 = [0x200, 0x201, 0x202, 0x3ff, 0x400, 0x401]

def _try_invalid(t, c, path):
    known, invalid = 0x3f, _invalid_access_ops
    if c.env.opts.minorversion >= 2:
        known, invalid = _known_access_42, _invalid_access_ops_42
    baseops = c.use_obj(path)
    for i in invalid:
        res = c.compound(baseops + [op.access(i)])
        if res.status == NFS4_OK:
            supported = res.resarray[-1].switch.switch.supported
            access = res.resarray[-1].switch.switch.access
            if supported & ~known or access & ~known:
                t.fail("ACCESS with invalid argument 0x%x returned "
                       "supported=0x%x, access=0x%x." %
                       (i, supported, access))
        else:
            check(res, NFS4ERR_INVAL, "ACCESS with invalid argument 0x%x" % i)

@ported40
def testReadFile(t, env):
    """ACCESS with read permission of testtree file

    FLAGS: access file all ported40
    XDEPEND: LOOKFILE
    CODE: ACC1r
    """
    _try_read(env.c1, env.opts.usefile)

@ported40
def testReadDir(t, env):
    """ACCESS with read permission of testtree dir

    FLAGS: access dir all ported40
    XDEPEND: LOOKDIR
    CODE: ACC1d
    """
    _try_read(env.c1, env.opts.usedir)

@ported40
def testReadLink(t, env):
    """ACCESS with read permission of testtree symlink

    FLAGS: access symlink all ported40
    XDEPEND: LOOKLINK
    CODE: ACC1a
    """
    _try_read(env.c1, env.opts.uselink)

@ported40
def testReadFifo(t, env):
    """ACCESS with read permission of testtree fifo

    FLAGS: access fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: ACC1f
    """
    _try_read(env.c1, env.opts.usefifo)

@ported40
def testReadSocket(t, env):
    """ACCESS with read permission of testtree socket

    FLAGS: access socket all ported40
    XDEPEND: LOOKSOCK
    CODE: ACC1s
    """
    _try_read(env.c1, env.opts.usesocket)

@ported40
def testReadChar(t, env):
    """ACCESS with read permission of testtree character device

    FLAGS: access char all ported40
    XDEPEND: LOOKCHAR
    CODE: ACC1c
    """
    _try_read(env.c1, env.opts.usechar)

@ported40
def testReadBlock(t, env):
    """ACCESS with read permission of testtree block device

    FLAGS: access block all ported40
    XDEPEND: LOOKBLK
    CODE: ACC1b
    """
    _try_read(env.c1, env.opts.useblock)

@ported40
def testAllDir(t, env):
    """ACCESS All valid combinations of arguments on directory

    FLAGS: access dir all ported40
    XDEPEND: LOOKDIR
    CODE: ACC2d
    """
    _try_all_combos(t, env.c1, env.opts.usedir, ACCESS4_EXECUTE)

@ported40
def testAllFile(t, env):
    """ACCESS All valid combinations of arguments on file

    FLAGS: access file all ported40
    XDEPEND: LOOKFILE
    CODE: ACC2r
    """
    _try_all_combos(t, env.c1, env.opts.usefile,
                    ACCESS4_LOOKUP | ACCESS4_DELETE)

@ported40
def testAllFifo(t, env):
    """ACCESS All valid combinations of arguments on fifo

    FLAGS: access fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: ACC2f
    """
    _try_all_combos(t, env.c1, env.opts.usefifo,
                    ACCESS4_LOOKUP | ACCESS4_DELETE)

@ported40
def testAllLink(t, env):
    """ACCESS All valid combinations of arguments on link

    FLAGS: access symlink all ported40
    XDEPEND: LOOKLINK
    CODE: ACC2a
    """
    _try_all_combos(t, env.c1, env.opts.uselink,
                    ACCESS4_LOOKUP | ACCESS4_DELETE)

@ported40
def testAllSocket(t, env):
    """ACCESS All valid combinations of arguments on socket

    FLAGS: access socket all ported40
    XDEPEND: LOOKSOCK
    CODE: ACC2s
    """
    _try_all_combos(t, env.c1, env.opts.usesocket,
                    ACCESS4_LOOKUP | ACCESS4_DELETE)

@ported40
def testAllChar(t, env):
    """ACCESS All valid combinations of arguments on character device

    FLAGS: access char all ported40
    XDEPEND: LOOKCHAR
    CODE: ACC2c
    """
    _try_all_combos(t, env.c1, env.opts.usechar,
                    ACCESS4_LOOKUP | ACCESS4_DELETE)

@ported40
def testAllBlock(t, env):
    """ACCESS All valid combinations of arguments on block device

    FLAGS: access block all ported40
    XDEPEND: LOOKBLK
    CODE: ACC2b
    """
    _try_all_combos(t, env.c1, env.opts.useblock,
                    ACCESS4_LOOKUP | ACCESS4_DELETE)

@ported40
def testNoFh(t, env):
    """ACCESS should fail with NFS4ERR_NOFILEHANDLE if no (cfh)

    FLAGS: access emptyfh all ported40
    CODE: ACC3
    """
    c = env.c1
    res = c.compound([op.access(ACCESS4_READ)])
    check(res, NFS4ERR_NOFILEHANDLE, "ACCESS with no <cfh>")

@ported40
def testInvalidsFile(t, env):
    """ACCESS should fail with NFS4ERR_INVAL on invalid arguments

    FLAGS: access file all ported40
    XDEPEND: LOOKFILE
    CODE: ACC4r
    """
    _try_invalid(t, env.c1, env.opts.usefile)

@ported40
def testInvalidsDir(t, env):
    """ACCESS should fail with NFS4ERR_INVAL on invalid arguments

    FLAGS: access dir all ported40
    XDEPEND: LOOKDIR
    CODE: ACC4d
    """
    _try_invalid(t, env.c1, env.opts.usedir)

@ported40
def testInvalidsFifo(t, env):
    """ACCESS should fail with NFS4ERR_INVAL on invalid arguments

    FLAGS: access fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: ACC4f
    """
    _try_invalid(t, env.c1, env.opts.usefifo)

@ported40
def testInvalidsLink(t, env):
    """ACCESS should fail with NFS4ERR_INVAL on invalid arguments

    FLAGS: access symlink all ported40
    XDEPEND: LOOKLINK
    CODE: ACC4a
    """
    _try_invalid(t, env.c1, env.opts.uselink)

@ported40
def testInvalidsSocket(t, env):
    """ACCESS should fail with NFS4ERR_INVAL on invalid arguments

    FLAGS: access socket all ported40
    XDEPEND: LOOKSOCK
    CODE: ACC4s
    """
    _try_invalid(t, env.c1, env.opts.usesocket)

@ported40
def testInvalidsChar(t, env):
    """ACCESS should fail with NFS4ERR_INVAL on invalid arguments

    FLAGS: access char all ported40
    XDEPEND: LOOKCHAR
    CODE: ACC4c
    """
    _try_invalid(t, env.c1, env.opts.usechar)

@ported40
def testInvalidsBlock(t, env):
    """ACCESS should fail with NFS4ERR_INVAL on invalid arguments

    FLAGS: access block all ported40
    XDEPEND: LOOKBLK
    CODE: ACC4b
    """
    _try_invalid(t, env.c1, env.opts.useblock)
