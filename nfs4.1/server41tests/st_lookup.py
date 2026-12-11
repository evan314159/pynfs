from xdrdef.nfs4_const import *
from .environment import check, fail, get_invalid_utf8strings
import rpc.rpc as rpc
import nfs_ops
from nfs4lib import FancyNFS4Packer
from .compat40 import ported40
op = nfs_ops.NFS4ops()

def testHome(t, env):
    """LOOKUP home directory

    FLAGS: lookup all
    CODE: HOME
    """
    c1 = env.c1.new_client(env.testname(t))
    sess1 = c1.create_session()
    res = sess1.compound(env.home + [op.getfh()])
    check(res)
    
def testNoFh(t, env):
    """LOOKUP should fail with NFS4ERR_NOFILEHANDLE if no (cfh)

    FLAGS: lookup emptyfh all
    CODE: LOOK1
    """
    c1 = env.c1.new_client(env.testname(t))
    sess1 = c1.create_session()
    res = sess1.compound([op.lookup(env.testname(t))])
    check(res, NFS4ERR_NOFILEHANDLE, "LOOKUP with no <cfh>")

def testNonExistent(t, env):
    """LOOKUP with non-existent components should return NFS4ERR_NOENT

    FLAGS: lookup all
    CODE: LOOK2
    """
    name = env.testname(t)
    c1 = env.c1.new_client(name)
    sess1 = c1.create_session()
    res = sess1.compound(env.home + [op.lookup(name)])
    check(res, NFS4ERR_NOENT,
          "LOOKUP with non-existant component '%s'" % name)

def testZeroLength(t, env):
    """LOOKUP with zero length name should return NFS4ERR_INVAL

    FLAGS: lookup all
    CODE: LOOK3
    """
    c1 = env.c1.new_client(env.testname(t))
    sess1 = c1.create_session()
    res = sess1.compound([op.putrootfh(), op.lookup(b'')])
    check(res, NFS4ERR_INVAL, "LOOKUP with no zero-length component")

def testLongName(t, env):
    """LOOKUP should fail with NFS4ERR_NAMETOOLONG with long filenames

    FLAGS: lookup longname all
    CODE: LOOK4
    """
    c1 = env.c1.new_client(env.testname(t))
    sess1 = c1.create_session()
    res = sess1.compound([op.putrootfh(), op.lookup(b'abc' * 512)])
    check(res, NFS4ERR_NAMETOOLONG, "LOOKUP with very long component")
    # STUB - if get NOENT, check fattr4_maxname
    # NOTE there is NO limit on component4 length

##############################################################
# Tests ported from nfs4.0/servertests/st_lookup.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.  The 4.0 tests LOOK1 to LOOK4 are not ported, because
# the 4.1 tests above with the same codes test the same things.

@ported40
def testDir(t, env):
    """LOOKUP testtree dir

    FLAGS: lookup testtree dir all ported40
    CODE: LOOKDIR
    """
    c = env.c1
    path = env.opts.usedir
    res = c.compound(c.use_obj(path))
    check(res, msg="LOOKUP of /%s"%b'/'.join(path))

@ported40
def testFile(t, env):
    """LOOKUP testtree file

    FLAGS: lookup testtree file all ported40
    CODE: LOOKFILE
    """
    c = env.c1
    path = env.opts.usefile
    res = c.compound(c.use_obj(path))
    check(res, msg="LOOKUP of /%s"%b'/'.join(path))

@ported40
def testLink(t, env):
    """LOOKUP testtree symlink

    FLAGS: lookup testtree symlink all ported40
    CODE: LOOKLINK
    """
    c = env.c1
    path = env.opts.uselink
    res = c.compound(c.use_obj(path))
    check(res, msg="LOOKUP of /%s"%b'/'.join(path))

@ported40
def testBlock(t, env):
    """LOOKUP testtree block device

    FLAGS: lookup testtree block all ported40
    CODE: LOOKBLK
    """
    c = env.c1
    path = env.opts.useblock
    res = c.compound(c.use_obj(path))
    check(res, msg="LOOKUP of /%s"%b'/'.join(path))

@ported40
def testChar(t, env):
    """LOOKUP testtree character device

    FLAGS: lookup testtree char all ported40
    CODE: LOOKCHAR
    """
    c = env.c1
    path = env.opts.usechar
    res = c.compound(c.use_obj(path))
    check(res, msg="LOOKUP of /%s"%b'/'.join(path))

@ported40
def testSocket(t, env):
    """LOOKUP testtree socket

    FLAGS: lookup testtree socket all ported40
    CODE: LOOKSOCK
    """
    c = env.c1
    path = env.opts.usesocket
    res = c.compound(c.use_obj(path))
    check(res, msg="LOOKUP of /%s"%b'/'.join(path))

@ported40
def testFifo(t, env):
    """LOOKUP testtree fifo

    FLAGS: lookup testtree fifo all ported40
    CODE: LOOKFIFO
    """
    c = env.c1
    path = env.opts.usefifo
    res = c.compound(c.use_obj(path))
    check(res, msg="LOOKUP of /%s"%b'/'.join(path))

@ported40
def testFileNotDir(t, env):
    """LOOKUP with file for cfh should give NFS4ERR_NOTDIR

    FLAGS: lookup file all ported40
    XDEPEND: LOOKFILE
    CODE: LOOK5r
    """
    c = env.c1
    path = env.opts.usefile + [b'foo']
    res = c.compound(c.use_obj(path))
    check(res, NFS4ERR_NOTDIR, "LOOKUP using file for cfh")

@ported40
def testBlockNotDir(t, env):
    """LOOKUP with block device for cfh should give NFS4ERR_NOTDIR

    FLAGS: lookup block all ported40
    XDEPEND: LOOKBLK
    CODE: LOOK5b
    """
    c = env.c1
    path = env.opts.useblock + [b'foo']
    res = c.compound(c.use_obj(path))
    check(res, NFS4ERR_NOTDIR, "LOOKUP using block device for cfh")

@ported40
def testCharNotDir(t, env):
    """LOOKUP with character device for cfh should give NFS4ERR_NOTDIR

    FLAGS: lookup char all ported40
    XDEPEND: LOOKCHAR
    CODE: LOOK5c
    """
    c = env.c1
    path = env.opts.usechar + [b'foo']
    res = c.compound(c.use_obj(path))
    check(res, NFS4ERR_NOTDIR, "LOOKUP using character device for cfh")

@ported40
def testSocketNotDir(t, env):
    """LOOKUP with socket for cfh should give NFS4ERR_NOTDIR

    FLAGS: lookup socket all ported40
    XDEPEND: LOOKSOCK
    CODE: LOOK5s
    """
    c = env.c1
    path = env.opts.usesocket + [b'foo']
    res = c.compound(c.use_obj(path))
    check(res, NFS4ERR_NOTDIR, "LOOKUP using socket for cfh")

@ported40
def testSymlinkNotDir(t, env):
    """LOOKUP with symlink for cfh should give NFS4ERR_SYMLINK

    FLAGS: lookup symlink all ported40
    XDEPEND: LOOKLINK
    CODE: LOOK5a
    """
    c = env.c1
    path = env.opts.uselink + [b'foo']
    res = c.compound(c.use_obj(path))
    check(res, NFS4ERR_SYMLINK, "LOOKUP using symlink for cfh")

@ported40
def testFifoNotDir(t, env):
    """LOOKUP with fifo for cfh should give NFS4ERR_NOTDIR

    FLAGS: lookup fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: LOOK5f
    """
    c = env.c1
    path = env.opts.usefifo + [b'foo']
    res = c.compound(c.use_obj(path))
    check(res, NFS4ERR_NOTDIR, "LOOKUP using fifo for cfh")

@ported40
def testNonAccessable(t, env):
    """LOOKUP with non-accessable components should return NFS4ERR_ACCESS

    FLAGS: lookup all mode000 ported40
    XDEPEND: MKDIR
    CODE: LOOK6
    """
    # Create dir/foo, and set mode of dir to 0o000
    c = env.c1
    dir = c.homedir + [t.word()]
    res = c.create_obj(dir)
    check(res)
    res = c.create_obj(dir + [b'foo'])
    check(res)
    res = c.compound(c.use_obj(dir) + [c.setattr({FATTR4_MODE:0})])
    check(res)
    # Now try to lookup foo
    res = c.compound(c.use_obj(dir))
    check(res)
    res = c.compound(c.use_obj(dir + [b'foo']))
    if env.opts.uid == 0:
        check(res, [NFS4_OK, NFS4ERR_ACCESS], "LOOKUP object in a dir with mode=0o000")
    else:
        check(res, NFS4ERR_ACCESS, "LOOKUP object in a dir with mode=0o000")

@ported40
def testInvalidUtf8(t, env):
    """LOOKUP with bad UTF-8 name strings should return NFS4ERR_INVAL

    FLAGS: lookup utf8 ganesha ported40
    XDEPEND:
    CODE: LOOK7
    """
    c = env.c1
    for name in get_invalid_utf8strings():
        res = c.compound(c.use_obj(c.homedir + [name]))
        check(res, NFS4ERR_INVAL,
              "LOOKUP object with invalid utf-8 name %s" % repr(name)[1:-1])

@ported40
def testDots(t, env):
    """LOOKUP on  . and ..

    _NOENT or _BADNAME - PASS

    The 4.0 original has the same docstring and the same code.  OK was
    never accepted, so the docstring now matches the code.

    FLAGS: lookup dots all ported40
    XDEPEND: MKDIR
    CODE: LOOK8
    """
    # Create dir/foo
    c = env.c1
    dir = c.homedir + [t.word()]
    res = c.create_obj(dir)
    check(res)
    res = c.create_obj(dir + [b'foo'])
    check(res)
    # Run tests
    res1 = c.compound(c.use_obj(dir + [b'.']))
    check(res1, [NFS4ERR_NOENT, NFS4ERR_BADNAME],
              "LOOKUP a nonexistant '.'")
    res2 = c.compound(c.use_obj(dir + [b'..']))
    check(res2, [NFS4ERR_NOENT, NFS4ERR_BADNAME],
              "LOOKUP a nonexistant '..'")
    res1 = c.compound(c.use_obj(dir + [b'.', b'foo']))
    check(res1, [NFS4ERR_NOENT, NFS4ERR_BADNAME],
              "LOOKUP a nonexistant '.'")
    res2 = c.compound(c.use_obj(dir + [b'..', t.word()]))
    check(res2, [NFS4ERR_NOENT, NFS4ERR_BADNAME],
              "LOOKUP a nonexistant '..'")

@ported40
def testUnaccessibleDir(t, env):
    """LOOKUP with (cfh) in unaccessible directory

    FLAGS: lookup all mode000 ported40
    XDEPEND: MKDIR MODE
    CODE: LOOK9
    """
    c = env.c1
    path = c.homedir + [t.word()]
    c.maketree([t.word(), [b'hidden']])
    ops = c.use_obj(path) + [c.setattr({FATTR4_MODE:0})]
    res = c.compound(ops)
    check(res, msg="Setting mode=0 on directory %s" % t.word())
    res = c.compound(c.use_obj(path + [b'hidden']))
    if env.opts.uid == 0:
        check(res, [NFS4_OK, NFS4ERR_ACCESS], "LOOKUP off of dir with mode=0o000")
    else:
        check(res, NFS4ERR_ACCESS, "LOOKUP off of dir with mode=0o000")

@ported40
def testBadOpaque(t, env):
    """LOOKUP with a path component that has an incorrect array length

    FLAGS: lookup all ported40
    CODE: LOOK10
    """
    def bad_opaque(data):
        if data.startswith(b"setlength="):
            countstr = data[10:]
            base = 10
            if countstr.startswith(b"0x"):
                base = 16
            count = int(countstr, base)
            p.pack_uint(count)
            p.pack_fstring(30, b"This is a BUGGY path component")
        else:
            p.pack_string(data)
    c = env.c1
    # The 4.1 client packs each COMPOUND with a new packer, so the test
    # passes a packer class whose pack_opaque is bad_opaque, in place of
    # patching the 4.0 client's c.nfs4packer.
    class BadOpaquePacker(FancyNFS4Packer):
        def pack_opaque(self, data):
            nonlocal p
            p = self
            bad_opaque(data)
    p = None
    try:
        res = c.compound([op.putrootfh(), op.lookup(b"setlength=0xcccccccc")],
                         packer=BadOpaquePacker)
        check(res, NFS4ERR_BADXDR)
    except rpc.RPCAcceptError as e:
        if e.stat == rpc.GARBAGE_ARGS:
            # This is correct response
            return
        t.fail("Using bad opque should return GARBAGE_ARGS, "
               "or NFS4ERR_BADXDR instead got %s" % e)
