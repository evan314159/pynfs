# Tests ported from nfs4.0/servertests/st_create.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import createtype4, specdata4
from .environment import check
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

def getDefaultAttr(c):
    attr = {}
    #attr[FATTR4_OWNER] = c.security.get_owner()
    #attr[FATTR4_OWNER_GROUP] = c.security.get_group()
    attr[FATTR4_MODE] = 0o755
    return attr

def _test_create(t, env, type, name, **keywords):
    c = env.c1
    ops = c.go_home()
    objtype = createtype4(type, **keywords)
    ops += [op.create(objtype, t.word(), getDefaultAttr(c))]
    res = c.compound(ops)
    if res.status == NFS4ERR_BADTYPE:
        t.fail_support("CREATE of a %s returns _BADTYPE" % name)
    elif res.status == NFS4ERR_PERM:
        t.fail_support("CREATE of a %s returns _PERM"% name)
    check(res, msg="CREATE in empty dir")

    # Try again, should get NFS4ERR_EXIST
    res = c.compound(ops)
    check(res, NFS4ERR_EXIST)

def _test_notdir(t, env, devpath):
    c = env.c1
    res = c.create_obj(devpath + [t.word()])
    check(res, NFS4ERR_NOTDIR)

@ported40
def testDir(t, env):
    """CREATE a directory

    FLAGS: create dir all ported40
    CODE: MKDIR
    """
    _test_create(t, env, NF4DIR, b'directory')

#FRED - test with existant vs nonexistant file
#       (sec 14.2.25 says shouldn't matter)
@ported40
def testLink(t, env):
    """CREATE a symbolic link

    FLAGS: create symlink all ported40
    CODE: MKLINK
    """
    _test_create(t, env, NF4LNK, 'link', **{'linkdata':b'/etc/X11'})

@ported40
def testBlock(t, env):
    """CREATE a block device

    FLAGS: create block all ported40
    CODE: MKBLK
    """
    devdata = specdata4(1, 2)
    _test_create(t, env, NF4BLK, 'block device', **{'devdata':devdata})

@ported40
def testChar(t, env):
    """CREATE a character device

    FLAGS: create char all ported40
    CODE: MKCHAR
    """
    devdata = specdata4(1, 2)
    _test_create(t, env, NF4CHR, 'char device', **{'devdata':devdata})

@ported40
def testSocket(t, env):
    """CREATE a socket

    FLAGS: create socket all ported40
    CODE: MKSOCK
    """
    _test_create(t, env, NF4SOCK, 'socket')

@ported40
def testFIFO(t, env):
    """CREATE a FIFO

    FLAGS: create fifo all ported40
    CODE: MKFIFO
    """
    _test_create(t, env, NF4FIFO, 'fifo')

@ported40
def testDirOffLink(t, env):
    """CREATE a dir off a symbolic link

    FLAGS: create symlink all ported40
    XDEPEND: LOOKLINK
    CODE: CR2
    """
    c = env.c1
    res = c.create_obj(env.opts.uselink + [t.word()])
    # RFC 8881 section 18.4.3 gives NOTDIR for a non-directory current
    # filehandle.  The 4.0 original also accepted SYMLINK, which is not in
    # the CREATE error list of section 15.2.
    check(res, NFS4ERR_NOTDIR)

@ported40
def testDirOffBlock(t, env):
    """CREATE dir off a block device

    FLAGS: create block all ported40
    XDEPEND: LOOKBLK
    CODE: CR3
    """
    _test_notdir(t, env, env.opts.useblock)

@ported40
def testDirOffChar(t, env):
    """CREATE dir off a character device

    FLAGS: create char all ported40
    XDEPEND: LOOKCHAR
    CODE: CR4
    """
    _test_notdir(t, env, env.opts.usechar)

@ported40
def testDirOffSocket(t, env):
    """CREATE dir off a socket

    FLAGS: create socket all ported40
    XDEPEND: LOOKSOCK
    CODE: CR5
    """
    _test_notdir(t, env, env.opts.usesocket)

@ported40
def testDirOffFIFO(t, env):
    """CREATE dir off a FIFO

    FLAGS: create fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: CR6
    """
    _test_notdir(t, env, env.opts.usefifo)

@ported40
def testDirOffFile(t, env):
    """Create dir off a file

    FLAGS: create file all ported40
    XDEPEND: LOOKFILE
    CODE: CR7
    """
    _test_notdir(t, env, env.opts.usefile)

@ported40
def testNoFh(t, env):
    """CREATE should fail with NFS4ERR_NOFILEHANDLE if no (cfh)

    FLAGS: create emptyfh all ported40
    XDEPEND:
    CODE: CR8
    """
    c = env.c1
    objtype = createtype4(NF4DIR)
    ops = [op.create(objtype, t.word(), getDefaultAttr(c))]
    res = c.compound(ops)
    check(res, NFS4ERR_NOFILEHANDLE, "CREATE with no <cfh>")

@ported40
def testZeroLength(t, env):
    """CREATE with zero length name should return NFS4ERR_INVAL

    FLAGS: create all ported40
    CODE: CR9
    """
    c = env.c1
    res = c.create_obj(c.homedir + [b''])
    check(res, NFS4ERR_INVAL, "CREATE with zero-length name")

@ported40
def testZeroLengthForLNK(t, env):
    """CREATE with zero length name should return NFS4ERR_INVAL

    FLAGS: create symlink all ported40
    CODE: CR9a
    """
    c = env.c1
    ops = c.go_home()
    objtype = createtype4(NF4LNK, **{'linkdata':b''})
    ops += [op.create(objtype, t.word(), getDefaultAttr(c))]
    res = c.compound(ops)
    # The 4.0 original also accepted NOENT, which is not in the CREATE
    # error list of RFC 8881 section 15.2.
    check(res, NFS4ERR_INVAL, "CREATE with zero-length name for SYMLINK")

@ported40
def testRegularFile(t, env):
    """CREATE should fail with NFS4ERR_BADTYPE for regular files

    (see p245 of RPC 3530)

    FLAGS: create all ported40
    CODE: CR10
    """
    c = env.c1
    res = c.create_obj(c.homedir + [t.word()], NF4REG)
    check(res, NFS4ERR_BADTYPE, "CREATE with a regular file")

@ported40
def testInvalidAttrmask(t, env):
    """CREATE should fail with NFS4ERR_INVAL on invalid attrmask

    Comments: We are using a read-only attribute on CREATE, which
    should return NFS4ERR_INVAL.

    FLAGS: create all ported40
    CODE: CR11
    """
    c = env.c1
    res = c.create_obj(c.homedir + [t.word()], attrs={FATTR4_LINK_SUPPORT: TRUE})
    check(res, NFS4ERR_INVAL, "Using read-only attr in CREATE")

@ported40
def testUnsupportedAttributes(t, env):
    """CREATE should fail with NFS4ERR_ATTRNOTSUPP on unsupported attrs

    FLAGS: create all ported40
    XDEPEND: LOOKDIR
    CODE: CR12
    """
    c = env.c1
    supported = c.supportedAttrs(env.opts.usedir)
    count = 0
    for attr in env.attr_info:
        if attr.writable and not supported & attr.mask:
            count += 1
            attrs = {attr.bitnum : attr.sample}
            res = c.create_obj(c.homedir + [t.word()], attrs=attrs)
            if env.opts.minorversion < 2 and \
               attr.bitnum > FATTR4_FS_CHARSET_CAP:
                # An NFSv4.2 attribute sent with minor version 1.  RFC 8178
                # section 8.2: "When an attribute is used that is not known
                # in the specified minor version, NFS4ERR_INVAL (as opposed
                # to NFS4ERR_ATTRNOTSUPP) should be returned."
                check(res, NFS4ERR_INVAL, warnlist=[NFS4ERR_ATTRNOTSUPP],
                      msg="CREATE with attr %s, which minor version 1 "
                      "does not define" % attr.name)
                continue
            check(res, NFS4ERR_ATTRNOTSUPP,
                      "Using unsupported attr %s in CREATE" % attr.name)
    if count==0:
        t.pass_warn("There were no unsupported writable attributes, "
                    "nothing tested")

@ported40
def testDots(t, env):
    """CREATE with . or .. should succeed or return NFS4ERR_BADNAME

    FLAGS: create dots all ported40
    CODE: CR13
    """
    c = env.c1
    # RFC 8881 section 18.4.3 does not say what CREATE does with '.' or
    # '..'.  pynfs takes the strictest reading and accepts only OK or
    # BADNAME, so EXIST fails.
    res = c.create_obj(c.homedir + [b'.'])
    check(res, [NFS4_OK, NFS4ERR_BADNAME],
                  "Trying to CREATE a dir named '.'")
    res2 = c.create_obj(c.homedir + [b'..'])
    check(res2, [NFS4_OK, NFS4ERR_BADNAME],
                  "Trying to CREATE a dir named '..'")
    if res.status == NFS4_OK or res2.status == NFS4_OK:
        t.pass_warn("Allowed creation of dir named '.' or '..'")

@ported40
def testSlash(t, env):
    """CREATE with "/" in filename should return OK or _BADNAME or _BADCHAR

    Make sure / in file names are not treated as directory
    separator. Servers supporting "/" in file names should return
    NFS4_OK. Others should return NFS4ERR_BADNAME or NFS4ERR_BADCHAR.
    NFS4ERR_EXIST should not be returned.

    FLAGS: create all ported40
    XDEPEND: MKDIR
    CODE: CR14
    """
    # Setup
    c = env.c1
    res = c.create_obj(c.homedir + [t.word()])
    check(res)
    res = c.create_obj(c.homedir + [t.word(), b'foo'])
    check(res)
    # Test
    # RFC 8881 section 14.2 only says a server SHOULD reject a component
    # with an illegal character.  pynfs takes the strictest reading and
    # fails on any status except OK, BADNAME or BADCHAR.
    res = c.create_obj(c.homedir + [t.word() + b'/foo'])
    if res.status == NFS4_OK:
        t.pass_warn("Allowed creation of dir named '%s/foo'" % t.word())
    check(res, [NFS4ERR_BADNAME, NFS4ERR_BADCHAR],
                  "Creation of dir named '%s/foo'" % t.word())

@ported40
def testLongName(t, env):
    """CREATE should fail with NFS4ERR_NAMETOOLONG with long filenames

    FLAGS: create longname all ported40
    CODE: CR15
    """
    c = env.c1
    res = c.create_obj(c.homedir + [env.longname])
    check(res, NFS4ERR_NAMETOOLONG, "CREATE with very long component")
