# Tests ported from nfs4.0/servertests/st_link.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check, get_invalid_utf8strings
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

def _basictest(t, c, path, error=NFS4_OK):
    """Link to path, and make sure FATTR4_NUMLINKS increases by one"""
    d = c.do_getattrdict(path, [FATTR4_NUMLINKS])
    if d:
        oldcount = d[FATTR4_NUMLINKS]
    res = c.link(path, c.homedir + [t.word()])
    check(res, error,
          "Creating hard link %s to /%s" % (t.word(), b'/'.join(path)))
    if d and res.status==NFS4_OK:
        newcount = c.do_getattrdict(path, [FATTR4_NUMLINKS])[FATTR4_NUMLINKS]
        if newcount - 1 != oldcount:
            t.fail("Numlinks went from %i to %i" % (oldcount, newcount))

# Any code that uses hard links must depend on this test
@ported40
def testSupported(t, env):
    """LINK test for support

    FLAGS: link all ported40
    CODE: LINKS
    """
    c = env.c1
    d = c.do_getattrdict(c.homedir, [FATTR4_LINK_SUPPORT])
    if not d[FATTR4_LINK_SUPPORT]:
        t.fail_support("Hard links not supported")


@ported40
def testFile(t, env):
    """LINK a regular file

    FLAGS: link file all ported40
    XDEPEND: LINKS LOOKFILE
    CODE: LINK1r
    """
    _basictest(t, env.c1, env.opts.usefile)

@ported40
def testDir(t, env):
    """LINK a dir

    FLAGS: link dir all ported40
    XDEPEND: LINKS LOOKDIR
    CODE: LINK1d
    """
    _basictest(t, env.c1, env.opts.usedir, NFS4ERR_ISDIR)

@ported40
def testFifo(t, env):
    """LINK a fifo

    FLAGS: link fifo all ported40
    XDEPEND: LINKS LOOKFIFO
    CODE: LINK1f
    """
    _basictest(t, env.c1, env.opts.usefifo)

@ported40
def testLink(t, env):
    """LINK a symlink

    FLAGS: link symlink all ported40
    XDEPEND: LINKS LOOKLINK
    CODE: LINK1a
    """
    # RFC 8881 section 18.9.3 does not say whether a symlink can be a
    # LINK source.  pynfs takes the strictest reading and requires OK.
    _basictest(t, env.c1, env.opts.uselink)

@ported40
def testBlock(t, env):
    """LINK a block device

    FLAGS: link block all ported40
    XDEPEND: LINKS LOOKBLK
    CODE: LINK1b
    """
    _basictest(t, env.c1, env.opts.useblock)

@ported40
def testChar(t, env):
    """LINK a character device

    FLAGS: link char all ported40
    XDEPEND: LINKS LOOKCHAR
    CODE: LINK1c
    """
    _basictest(t, env.c1, env.opts.usechar)

@ported40
def testSocket(t, env):
    """LINK a socket

    FLAGS: link socket all ported40
    XDEPEND: LINKS LOOKSOCK
    CODE: LINK1s
    """
    _basictest(t, env.c1, env.opts.usesocket)

@ported40
def testNoSfh(t, env):
    """LINK should fail with NFS4ERR_NOFILEHANDLE if no (sfh)

    FLAGS: link emptyfh all ported40
    XDEPEND: LINKS
    CODE: LINK2
    """
    c = env.c1
    ops = c.go_home()
    ops += [op.link(t.word())]
    res = c.compound(ops)
    check(res, NFS4ERR_NOFILEHANDLE, "LINK with no <sfh>")

@ported40
def testNoCfh(t, env):
    """LINK should fail with NFS4ERR_NOFILEHANDLE if no (cfh)

    FLAGS: link emptyfh all ported40
    XDEPEND: LINKS
    CODE: LINK3
    """
    c = env.c1
    ops = [op.link(t.word())]
    res = c.compound(ops)
    check(res, NFS4ERR_NOFILEHANDLE, "LINK with no <cfh>")

@ported40
def testCfhFile(t, env):
    """LINK should fail with NFS4ERR_NOTDIR if cfh is not dir

    FLAGS: link file all ported40
    XDEPEND: LINKS LOOKFILE
    CODE: LINK4r
    """
    res = env.c1.link(env.opts.usefile, env.opts.usefile + [t.word()])
    check(res, NFS4ERR_NOTDIR, "LINK with <cfh> not a directory")

@ported40
def testCfhFifo(t, env):
    """LINK should fail with NFS4ERR_NOTDIR if cfh is not dir

    FLAGS: link fifo all ported40
    XDEPEND: LINKS LOOKFILE LOOKFIFO
    CODE: LINK4f
    """
    res = env.c1.link(env.opts.usefile, env.opts.usefifo + [t.word()])
    check(res, NFS4ERR_NOTDIR, "LINK with <cfh> not a directory")

@ported40
def testCfhLink(t, env):
    """LINK should fail with NFS4ERR_NOTDIR if cfh is not dir

    FLAGS: link symlink all ported40
    XDEPEND: LINKS LOOKFILE LOOKLINK
    CODE: LINK4a
    """
    res = env.c1.link(env.opts.usefile, env.opts.uselink + [t.word()])
    check(res, [NFS4ERR_NOTDIR, NFS4ERR_SYMLINK],
                "LINK with <cfh> not a directory")

@ported40
def testCfhBlock(t, env):
    """LINK should fail with NFS4ERR_NOTDIR if cfh is not dir

    FLAGS: link block all ported40
    XDEPEND: LINKS LOOKFILE LOOKBLK
    CODE: LINK4b
    """
    res = env.c1.link(env.opts.usefile, env.opts.useblock + [t.word()])
    check(res, NFS4ERR_NOTDIR, "LINK with <cfh> not a directory")

@ported40
def testCfhChar(t, env):
    """LINK should fail with NFS4ERR_NOTDIR if cfh is not dir

    FLAGS: link char all ported40
    XDEPEND: LINKS LOOKFILE LOOKCHAR
    CODE: LINK4c
    """
    res = env.c1.link(env.opts.usefile, env.opts.usechar + [t.word()])
    check(res, NFS4ERR_NOTDIR, "LINK with <cfh> not a directory")

@ported40
def testCfhSocket(t, env):
    """LINK should fail with NFS4ERR_NOTDIR if cfh is not dir

    FLAGS: link socket all ported40
    XDEPEND: LINKS LOOKFILE LOOKSOCK
    CODE: LINK4s
    """
    res = env.c1.link(env.opts.usefile, env.opts.usesocket + [t.word()])
    check(res, NFS4ERR_NOTDIR, "LINK with <cfh> not a directory")

@ported40
def testExists(t, env):
    """LINK should fail with NFS4ERR_EXIST if file exists

    FLAGS: link all ported40
    XDEPEND: LINKS LOOKFILE
    CODE: LINK5
    """
    c = env.c1
    res = c.link(env.opts.usefile, c.homedir + [t.word()])
    check(res, msg="Creating hardlink %s" % t.word())
    res = c.link(env.opts.usefile, c.homedir + [t.word()])
    check(res, NFS4ERR_EXIST, "LINK target already exists")

@ported40
def testZeroLenName(t, env):
    """LINK with zero length name should return NFS4ERR_INVAL

    FLAGS: link all ported40
    XDEPEND: LINKS LOOKFILE
    CODE: LINK6
    """
    c = env.c1
    res = c.link(env.opts.usefile, c.homedir + [b''])
    check(res, NFS4ERR_INVAL, "LINK with zero length name")

@ported40
def testLongName(t, env):
    """LINK should fail with NFS4ERR_NAMETOOLONG with long filename

    FLAGS: link longname all ported40
    XDEPEND: LINKS LOOKFILE
    CODE: LINK7
    """
    c = env.c1
    res = c.link(env.opts.usefile, c.homedir + [env.longname])
    check(res, NFS4ERR_NAMETOOLONG, "LINK with very long name")

@ported40
def testInvalidUtf8(t, env):
    """LINK with bad UTF-8 name strings should return NFS4ERR_INVAL

    FLAGS: link utf8 ganesha ported40
    XDEPEND: LINKS LOOKFILE MKDIR
    CODE: LINK8
    """
    c = env.c1
    res = c.create_obj(c.homedir + [t.word()])
    check(res)
    for name in get_invalid_utf8strings():
        res = c.link(env.opts.usefile, c.homedir + [t.word(), name])
        check(res, NFS4ERR_INVAL,
              "LINK with invalid utf8 name %s/%s" % (t.word(), repr(name)[1:-1]))

@ported40
def testDots(t, env):
    """LINK with . or .. should succeed or return NFSERR_BADNAME

    FLAGS: link dots all ported40
    XDEPEND: LINKS LOOKFILE MKDIR
    CODE: LINK9
    """
    c = env.c1
    dir = c.homedir + [t.word()]
    res = c.create_obj(dir)
    check(res)
    # RFC 8881 section 18.9.3 does not say what LINK does with '.' or
    # '..'.  pynfs takes the strictest reading and accepts only OK or
    # BADNAME, so EXIST fails.
    res1 = c.link(env.opts.usefile, dir + [b'.'])
    check(res1, [NFS4_OK, NFS4ERR_BADNAME],
                  "Trying to make a hardlink named '.'")
    res2 = c.link(env.opts.usefile, dir + [b'..'])
    check(res2, [NFS4_OK, NFS4ERR_BADNAME],
                  "Trying to make a hardlink named '..'")
    if res1.status == NFS4_OK or res2.status == NFS4_OK:
        t.pass_warn("Allowed creation of hardlink named '.' or '..'")
