# Tests ported from nfs4.0/servertests/st_remove.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check, get_invalid_utf8strings
from nfs4lib import list2bitmap
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

@ported40
def testDir(t, env):
    """REMOVE on existing, removable object

    FLAGS: remove dir all ported40
    XDEPEND: MKDIR
    CODE: RM1d
    """
    c = env.c1
    res = c.create_obj(t.word())
    check(res)
    ops = c.use_obj(c.homedir) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, msg="Removing dir %s" % t.word())

@ported40
def testLink(t, env):
    """REMOVE on existing, removable object

    FLAGS: remove symlink all ported40
    XDEPEND: MKLINK
    CODE: RM1a
    """
    c = env.c1
    res = c.create_obj(t.word(), NF4LNK)
    check(res)
    ops = c.use_obj(c.homedir) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, msg="Removing symlink %s" % t.word())

@ported40
def testBlock(t, env):
    """REMOVE on existing, removable object

    FLAGS: remove block all ported40
    XDEPEND: MKBLK
    CODE: RM1b
    """
    c = env.c1
    res = c.create_obj(t.word(), NF4BLK)
    check(res)
    ops = c.use_obj(c.homedir) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, msg="Removing block device %s" % t.word())

@ported40
def testChar(t, env):
    """REMOVE on existing, removable object

    FLAGS: remove char all ported40
    XDEPEND: MKCHAR
    CODE: RM1c
    """
    c = env.c1
    res = c.create_obj(t.word(), NF4CHR)
    check(res)
    ops = c.use_obj(c.homedir) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, msg="Removing character device %s" % t.word())

@ported40
def testFifo(t, env):
    """REMOVE on existing, removable object

    FLAGS: remove fifo all ported40
    XDEPEND: MKFIFO
    CODE: RM1f
    """
    c = env.c1
    res = c.create_obj(t.word(), NF4FIFO)
    check(res)
    ops = c.use_obj(c.homedir) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, msg="Removing fifo %s" % t.word())

@ported40
def testSocket(t, env):
    """REMOVE on existing, removable object

    FLAGS: remove socket all ported40
    XDEPEND: MKSOCK
    CODE: RM1s
    """
    c = env.c1
    res = c.create_obj(t.word(), NF4SOCK)
    check(res)
    ops = c.use_obj(c.homedir) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, msg="Removing socket %s" % t.word())

@ported40
def testFile(t, env):
    """REMOVE on existing, removable object

    FLAGS: remove file all ported40
    XDEPEND: MKFILE
    CODE: RM1r
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    # The 4.0 original left the file open.  RFC 8881 section 18.25.4 lets a
    # server return FILE_OPEN for an open file, so close it first.
    res = c.close_file(t.word(), fh, stateid)
    check(res, msg="CLOSE file %s" % t.word())
    ops = c.use_obj(c.homedir) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, msg="Removing file %s" % t.word())

@ported40
def testCfhFile(t, env):
    """REMOVE with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: remove file all ported40
    XDEPEND: LOOKFILE
    CODE: RM2r
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, NFS4ERR_NOTDIR, "REMOVE with non-dir cfh")

@ported40
def testCfhLink(t, env):
    """REMOVE with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: remove symlink all ported40
    XDEPEND: LOOKLINK
    CODE: RM2a
    """
    c = env.c1
    ops = c.use_obj(env.opts.uselink) + [op.remove(t.word())]
    res = c.compound(ops)
    # The 4.0 original also accepted SYMLINK, which is not in the REMOVE
    # error list of RFC 8881 section 15.2.  Section 18.25.3 gives NOTDIR.
    check(res, NFS4ERR_NOTDIR, "REMOVE with non-dir cfh")

@ported40
def testCfhBlock(t, env):
    """REMOVE with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: remove block all ported40
    XDEPEND: LOOKBLK
    CODE: RM2b
    """
    c = env.c1
    ops = c.use_obj(env.opts.useblock) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, NFS4ERR_NOTDIR, "REMOVE with non-dir cfh")

@ported40
def testCfhChar(t, env):
    """REMOVE with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: remove char all ported40
    XDEPEND: LOOKCHAR
    CODE: RM2c
    """
    c = env.c1
    ops = c.use_obj(env.opts.usechar) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, NFS4ERR_NOTDIR, "REMOVE with non-dir cfh")

@ported40
def testCfhFifo(t, env):
    """REMOVE with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: remove fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: RM2f
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefifo) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, NFS4ERR_NOTDIR, "REMOVE with non-dir cfh")

@ported40
def testCfhSocket(t, env):
    """REMOVE with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: remove socket all ported40
    XDEPEND: LOOKSOCK
    CODE: RM2s
    """
    c = env.c1
    ops = c.use_obj(env.opts.usesocket) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, NFS4ERR_NOTDIR, "REMOVE with non-dir cfh")

@ported40
def testNoFh(t, env):
    """REMOVE without (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: remove emptyfh all ported40
    CODE: RM3
    """
    c = env.c1
    res = c.compound([op.remove(t.word())])
    check(res, NFS4ERR_NOFILEHANDLE, "REMOVE with no <cfh>")

@ported40
def testZeroLengthTarget(t, env):
    """REMOVE with zero length target should return NFS4ERR_INVAL

    FLAGS: remove all ported40
    CODE: RM4
    """
    c = env.c1
    ops = c.use_obj(c.homedir) + [op.remove(b'')]
    res = c.compound(ops)
    check(res, NFS4ERR_INVAL, "REMOVE with zero length target")

@ported40
def testNonUTF8(t, env):
    """REMOVE with non-UTF8 components should return NFS4ERR_INVAL

    FLAGS: remove utf8 ganesha ported40
    XDEPEND: MKDIR
    CODE: RM5
    """
    c = env.c1
    basedir = c.homedir + [t.word()]
    res = c.create_obj(basedir)
    check(res)
    # RFC 8881 section 18.25.3 requires NFS4ERR_INVAL for a target that
    # "does not obey the UTF-8 definition (and the server is enforcing
    # UTF-8 encoding; see Section 14.4)".  Section 14.4: the server
    # enforces UTF-8 when fs_charset_cap has FSCHARSET_CAP4_ALLOWS_ONLY_UTF8.
    # A server that does not enforce it looks up the name and finds nothing.
    expect = [NFS4ERR_INVAL, NFS4ERR_NOENT]
    if c.supportedAttrs(basedir) & list2bitmap([FATTR4_FS_CHARSET_CAP]):
        cap = c.do_getattr(FATTR4_FS_CHARSET_CAP, basedir)
        if cap & FSCHARSET_CAP4_ALLOWS_ONLY_UTF8:
            expect = NFS4ERR_INVAL
    for name in get_invalid_utf8strings():
        ops = c.use_obj(basedir) + [op.remove(name)]
        res = c.compound(ops)
        check(res, expect, "Trying to remove file with invalid utf8 "
                                  "name %s/%s" % (t.word(), repr(name)[1:-1]))

@ported40
def testNonExistent(t, env):
    """REMOVE on non-existing object should return NFS4ERR_NOENT

    FLAGS: remove all ported40
    CODE: RM6
    """
    c = env.c1
    ops = c.use_obj(c.homedir) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, NFS4ERR_NOENT, "REMOVE non-existing object %s" % t.word())

@ported40
def testDots(t, env):
    """REMOVE on . or .. should return NFS4ERR_NOENT or NFS4ERR_BADNAME

    FLAGS: remove dots all ported40
    XDEPEND: MKDIR
    CODE: RM7
    """
    c = env.c1
    basedir = c.homedir + [t.word()]
    res = c.create_obj(basedir)
    check(res)
    # RFC 8881 section 18.25.3 does not say what REMOVE returns for '.' or
    # '..'.  pynfs takes the strictest reading and requires BADNAME.
    ops =  c.use_obj(basedir) + [op.remove(b'.')]
    res = c.compound(ops)
    check(res, NFS4ERR_BADNAME, "REMOVE nonexistant '.'", [NFS4ERR_NOENT])
    ops =  c.use_obj(basedir) + [op.remove(b'..')]
    res = c.compound(ops)
    check(res, NFS4ERR_BADNAME, "REMOVE nonexistant '..'", [NFS4ERR_NOENT])

@ported40
def testNotEmpty(t, env):
    """REMOVE called on nonempty directory should return NFS4ERR_NOTEMPTY

    FLAGS: remove all ported40
    XDEPEND: MKDIR
    CODE: RM8
    """
    c = env.c1
    # Create non-empty dir
    basedir = c.homedir + [t.word()]
    res = c.create_obj(basedir)
    check(res)
    res = c.create_obj(basedir + [t.word()])
    check(res)
    # Now try to remove it
    ops =  c.use_obj(c.homedir) + [op.remove(t.word())]
    res = c.compound(ops)
    check(res, NFS4ERR_NOTEMPTY, "REMOVE called on nonempty directory")
