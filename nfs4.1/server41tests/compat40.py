#
# compat40.py
#
# Run tests ported from the NFSv4.0 suite (nfs4.0/servertests) over
# NFSv4.1 sessions.
#
# The ported tests keep the code of the 4.0 originals.  The @ported40
# decorator hands each test an environment whose c1 and c2 offer the 4.0
# NFS4Client methods the tests use (init_connection, create_confirm,
# lock_file, ...), implemented over an NFSv4.1 session.  A ported test
# then differs from its 4.0 original only where NFSv4.1 differs.
#
# What changes under NFSv4.1 (RFC 8881):
# - Every COMPOUND starts with SEQUENCE.  init_connection() does
#   EXCHANGE_ID, CREATE_SESSION and RECLAIM_COMPLETE in place of
#   SETCLIENTID and SETCLIENTID_CONFIRM, and compound() creates the
#   session on first use.
# - Servers ignore the seqid in OPEN, CLOSE, LOCK, LOCKU and
#   OPEN_DOWNGRADE (section 8.8), so get_seqid() returns 0 and
#   advance_seqid() does nothing.
# - There is no OPEN_CONFIRM (section 18.16.3 forbids
#   OPEN4_RESULT_CONFIRM), so confirm() only checks the OPEN result.
# - OPEN asks for no delegation (OPEN4_SHARE_ACCESS_WANT_NO_DELEG,
#   section 18.16.3), as the 4.1 suite's open helpers do, unless the
#   test sets want_deleg on the client.  Most 4.0 tests never expect a
#   delegation; the delegation tests set want_deleg.
#
# The ported tests tag their dependencies XDEPEND instead of DEPEND.
# The 4.1 suite loads only DEPEND, so these lines document the 4.0
# dependency and are not enforced.
#

import functools
import time
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from nfs4lib import list2bitmap
from rpc.security import AuthSys
from .environment import check, fail, use_obj
import nfs_ops
op = nfs_ops.NFS4ops()

def ported40(test):
    """Decorator for a test ported from the NFSv4.0 suite"""
    @functools.wraps(test)
    def wrapper(t, env):
        return test(t, Env40(env, t))
    return wrapper

class _Opts40(object):
    """env.opts as the 4.0 suite sees it: opts.path is the test directory"""
    def __init__(self, opts):
        self._opts = opts
        self.path = opts.home

    def __getattr__(self, attr):
        return getattr(self._opts, attr)

class Env40(object):
    """The 4.0 suite's environment, over NFSv4.1 sessions"""
    longname = b"a" * 512

    def __init__(self, env, t):
        self._env = env
        self.opts = _Opts40(env.opts)
        name = env.testname(t)
        self.c1 = Client40(env, name + b"_1")
        opts = env.opts
        cred2 = AuthSys().init_cred(uid=opts.uid + 1, gid=opts.gid + 1,
                                    name=opts.machinename)
        self.c2 = Client40(env, name + b"_2", cred=cred2)

    def __getattr__(self, attr):
        return getattr(self._env, attr)

class Client40(object):
    """The NFSv4.0 suite's NFS4Client methods, over an NFSv4.1 session"""

    def __init__(self, env, name, cred=None):
        self.env = env
        self.c = env.c1
        self.id = name
        self.cred = cred
        self.homedir = env.opts.home
        self.verifier = env.new_verifier()
        self.sess = None
        self.clientid = 0
        self._count = 0
        self.want_deleg = False

    # Client ID and session

    def init_connection(self, id=None, verifier=None, cb_ident=None):
        """Get a client ID and a session (EXCHANGE_ID, CREATE_SESSION and
        RECLAIM_COMPLETE in place of SETCLIENTID/SETCLIENTID_CONFIRM)"""
        if id is None:
            id = self.id
            if self._count:
                id += b"_%d" % self._count
            self._count += 1
        if verifier is None:
            verifier = self.verifier
        client = self.c.new_client(id, verf=verifier, cred=self.cred)
        # Ask for the largest request and reply sizes.  The 4.0 tests
        # assume no COMPOUND size limit, and the server may lower them
        # (RFC 8881 section 18.36.3).
        fore = channel_attrs4(0, 0x7fffffff, 0x7fffffff, 8192, 128, 8, [])
        self.sess = client.create_session(fore_attrs=fore)
        res = self.sess.compound([op.reclaim_complete(FALSE)])
        check(res, msg="RECLAIM_COMPLETE")
        self.clientid = client.clientid
        return self.clientid, None

    def compound(self, ops, tag=None, **kwargs):
        if tag is not None:
            kwargs["tag"] = tag
        if self.sess is None:
            self.init_connection()
        return self.sess.compound(ops, **kwargs)

    def null(self):
        self.c.null()

    def get_seqid(self, owner):
        return 0

    def advance_seqid(self, owner, res):
        pass

    # Operation builders

    def getattr(self, attrlist=[]):
        return op.getattr(list2bitmap(attrlist))

    def readdir(self, cookie=0, cookieverf=b'', dircount=0, maxcount=4096,
                attr_request=[]):
        return op.readdir(cookie, cookieverf, dircount, maxcount,
                          list2bitmap(attr_request))

    def read(self, offset=0, count=2048, stateid=stateid4(0, b'')):
        return op.read(stateid, offset, count)

    def setattr(self, attrdict, stateid=None):
        if stateid is None:
            stateid = stateid4(0, b"")
        return op.setattr(stateid, attrdict)

    def open(self, owner, name=None, type=OPEN4_NOCREATE,
             mode=UNCHECKED4, attrs={FATTR4_MODE: 0o644}, verf=None,
             access=OPEN4_SHARE_ACCESS_READ,
             deny=OPEN4_SHARE_DENY_WRITE,
             claim_type=CLAIM_NULL, deleg_type=None, deleg_cur_info=None):
        if name is None:
            name = owner
        openowner = open_owner4(self.clientid, owner)
        if type == OPEN4_NOCREATE:
            openhow = openflag4(type)
        elif type == OPEN4_CREATE:
            if mode in [EXCLUSIVE4, EXCLUSIVE4_1] and verf is None:
                verf = self.verifier
            openhow = openflag4(type, createhow4(mode, attrs, verf,
                                                 creatverfattr(verf, attrs)))
        claim = open_claim4(claim_type, name, deleg_type, deleg_cur_info)
        if not self.want_deleg and \
           (access & OPEN4_SHARE_ACCESS_WANT_DELEG_MASK) == 0:
            access |= OPEN4_SHARE_ACCESS_WANT_NO_DELEG
        return op.open(0, access, deny, openowner, openhow, claim)

    def lookup_path(self, dir):
        return [op.lookup(comp) for comp in dir]

    def lookupp_path(self, dir):
        return [op.lookupp() for comp in dir]

    def go_home(self):
        return [op.putrootfh()] + self.lookup_path(self.homedir)

    def use_obj(self, file):
        return use_obj(file)

    # Helpers that send a COMPOUND

    def link(self, old, new):
        ops = self.use_obj(old) + [op.savefh()]
        ops += self.use_obj(new[:-1])
        ops += [op.link(new[-1])]
        return self.compound(ops)

    def do_getattrdict(self, file, attrlist):
        ops = self.use_obj(file) + [self.getattr(attrlist)]
        res = self.compound(ops)
        check(res)
        return res.resarray[-1].obj_attributes

    def do_getattr(self, attr, file=None):
        if file is None:
            file = self.homedir
        d = self.do_getattrdict(file, [attr])
        return d.get(attr)

    def do_getfh(self, path):
        res = self.compound(self.use_obj(path) + [op.getfh()])
        check(res)
        return res.resarray[-1].object

    def do_readdir(self, file, cookie=0, cookieverf=b'', attr_request=[],
                   dircount=4096, maxcount=4096):
        attrs = list2bitmap(attr_request)
        cookie = 0
        cookieverf = b''
        entries = []
        baseops = self.use_obj(file)
        count = 0
        while 1:
            count += 1
            readdirop = op.readdir(cookie, cookieverf, dircount, maxcount,
                                   attrs)
            res = self.compound(baseops + [readdirop])
            check(res, msg="READDIR with cookie=%i, maxcount=%i" %
                  (cookie, maxcount))
            reply = res.resarray[-1].reply
            if not reply.entries:
                if not reply.eof:
                    fail("READDIR had no entries")
                break
            # The 4.1 XDR code returns the entry4 list as a Python list.
            for entry in reply.entries:
                entry.attrdict = entry.attrs
                entry.count = count
                entries.append(entry)
            if reply.eof:
                break
            cookie = entry.cookie
            cookieverf = res.resarray[-1].cookieverf
        return entries

    def clean_dir(self, path):
        stateid = stateid4(0, b"")
        fh = self.do_getfh(path)
        for e in self.do_readdir(fh):
            ops = [op.putfh(fh), op.lookup(e.name),
                   op.setattr(stateid, {FATTR4_MODE: 0o755})]
            res = self.compound(ops)
            check(res, msg="Making sure %s is writable" % repr(e.name))
            ops = [op.putfh(fh), op.remove(e.name)]
            res = self.compound(ops)
            if res.status == NFS4ERR_NOTEMPTY:
                self.clean_dir(path + [e.name])
                res = self.compound(ops)
            check(res, msg="Trying to remove %s" % repr(e.name))

    def supportedAttrs(self, path=None):
        if not path:
            path = self.homedir
        d = self.do_getattrdict(path, [FATTR4_SUPPORTED_ATTRS])
        return d[FATTR4_SUPPORTED_ATTRS]

    def getLeaseTime(self):
        d = self.do_getattrdict([], [FATTR4_LEASE_TIME])
        return d[FATTR4_LEASE_TIME]

    def create_obj(self, path, type=NF4DIR, attrs={FATTR4_MODE: 0o755},
                   linkdata=b"/etc/X11"):
        if isinstance(path, bytes):
            path = self.homedir + [path]
        ops = [op.putrootfh()] + self.lookup_path(path[:-1])
        if type in [NF4DIR, NF4SOCK, NF4FIFO, NF4REG]:
            objtype = createtype4(type)
        elif type == NF4LNK:
            objtype = createtype4(NF4LNK, linkdata)
        elif type in [NF4BLK, NF4CHR]:
            objtype = createtype4(type, devdata=specdata4(1, 2))
        ops += [op.create(objtype, path[-1], attrs)]
        return self.compound(ops)

    def rename_obj(self, oldpath, newpath):
        ops = self.use_obj(oldpath[:-1]) + [op.savefh()]
        ops += self.use_obj(newpath[:-1])
        ops += [op.rename(oldpath[-1], newpath[-1])]
        return self.compound(ops)

    def create_file(self, owner, path=None, attrs={FATTR4_MODE: 0o644},
                    access=OPEN4_SHARE_ACCESS_BOTH,
                    deny=OPEN4_SHARE_DENY_WRITE,
                    mode=UNCHECKED4, verifier=None,
                    set_recall=0, recall_funct=None, recall_return=NFS4_OK):
        if set_recall:
            raise NotImplementedError("4.0 callbacks are not available; "
                                      "use the 4.1 callback hooks")
        if path is None:
            dir = self.homedir
            name = owner
        else:
            dir = path[:-1]
            name = path[-1]
        ops = self.use_obj(dir)
        ops += [self.open(owner, name, OPEN4_CREATE, mode, attrs, verifier,
                          access, deny)]
        ops += [op.getfh()]
        return self.compound(ops)

    def open_file(self, owner, path=None,
                  access=OPEN4_SHARE_ACCESS_READ,
                  deny=OPEN4_SHARE_DENY_WRITE,
                  claim_type=CLAIM_NULL, deleg_type=None, deleg_stateid=None,
                  set_recall=False, recall_funct=None, recall_return=NFS4_OK):
        if set_recall:
            raise NotImplementedError("4.0 callbacks are not available; "
                                      "use the 4.1 callback hooks")
        if path is None:
            dir = self.homedir
            name = owner
        else:
            dir = path[:-1]
            name = path[-1]
        deleg_cur_info = None
        if claim_type == CLAIM_NULL:
            ops = self.use_obj(dir)
        elif claim_type == CLAIM_PREVIOUS:
            ops = [op.putfh(path)]
        elif claim_type == CLAIM_DELEGATE_CUR:
            ops = self.use_obj(dir)
            deleg_cur_info = open_claim_delegate_cur4(deleg_stateid, name)
        else:
            ops = self.use_obj(dir)
        ops += [self.open(owner, name, access=access, deny=deny,
                          claim_type=claim_type, deleg_type=deleg_type,
                          deleg_cur_info=deleg_cur_info)]
        ops += [op.getfh()]
        return self.compound(ops)

    def confirm(self, owner, res):
        """Return the filehandle and stateid from an OPEN result.

        NFSv4.1 has no OPEN_CONFIRM, and RFC 8881 section 18.16.3 forbids
        OPEN4_RESULT_CONFIRM."""
        check(res)
        fhandle = res.resarray[-1].object
        stateid = res.resarray[-2].stateid
        if res.resarray[-2].rflags & OPEN4_RESULT_CONFIRM:
            fail("OPEN returned OPEN4_RESULT_CONFIRM, which NFSv4.1 forbids")
        return (fhandle, stateid)

    def create_confirm(self, owner, path=None, attrs={FATTR4_MODE: 0o644},
                       access=OPEN4_SHARE_ACCESS_BOTH,
                       deny=OPEN4_SHARE_DENY_WRITE,
                       mode=GUARDED4):
        res = self.create_file(owner, path, attrs, access, deny, mode)
        check(res, msg="Creating file %s" % _getname(owner, path))
        return self.confirm(owner, res)

    def open_confirm(self, owner, path=None,
                     access=OPEN4_SHARE_ACCESS_READ,
                     deny=OPEN4_SHARE_DENY_WRITE):
        res = self.open_file(owner, path, access, deny)
        check(res, msg="Opening file %s" % _getname(owner, path))
        return self.confirm(owner, res)

    def downgrade_file(self, owner, file, stateid,
                       access=OPEN4_SHARE_ACCESS_READ,
                       deny=OPEN4_SHARE_DENY_WRITE,
                       seqid=None):
        ops = self.use_obj(file)
        ops += [op.open_downgrade(stateid, 0, access, deny)]
        res = self.compound(ops)
        if res.status == NFS4_OK:
            res.stateid = res.resarray[-1].open_stateid
        return res

    def write_file(self, file, data, offset=0, stateid=stateid4(0, b''),
                   how=FILE_SYNC4):
        ops = self.use_obj(file) + [op.write(stateid, offset, how, data)]
        res = self.compound(ops)
        if res.status == NFS4_OK:
            res.count = res.resarray[-1].count
            res.committed = res.resarray[-1].committed
        return res

    def read_file(self, file, offset=0, count=2048, stateid=stateid4(0, b'')):
        ops = self.use_obj(file) + [self.read(offset, count, stateid)]
        res = self.compound(ops)
        if res.status == NFS4_OK:
            res.eof = res.resarray[-1].eof
            res.data = res.resarray[-1].data
        return res

    def lock_file(self, openowner, file, openstateid,
                  offset=0, len=0xffffffffffffffff, type=WRITE_LT,
                  lockseqid=0, openseqid=None, lockowner=None):
        if lockowner is None:
            lockowner = b"lockowner_%f" % time.time()
        ops = self.use_obj(file)
        nfs4_lock_owner = lock_owner4(self.clientid, lockowner)
        nfs4_open_owner = open_to_lock_owner4(0, openstateid, 0,
                                              nfs4_lock_owner)
        locker = locker4(TRUE, open_owner=nfs4_open_owner)
        ops += [op.lock(type, FALSE, offset, len, locker)]
        res = self.compound(ops)
        if res.status == NFS4_OK:
            res.lockid = res.resarray[-1].lock_stateid
        return res

    def relock_file(self, seqid, fh, stateid,
                    offset=0, len=0xffffffffffffffff, type=WRITE_LT):
        ops = [op.putfh(fh)]
        locker = locker4(FALSE, lock_owner=exist_lock_owner4(stateid, 0))
        ops += [op.lock(type, FALSE, offset, len, locker)]
        res = self.compound(ops)
        if res.status == NFS4_OK:
            res.lockid = res.resarray[-1].lock_stateid
        return res

    def unlock_file(self, seqid, file, stateid,
                    offset=0, len=0xffffffffffffffff):
        ops = self.use_obj(file)
        ops += [op.locku(READ_LT, 0, stateid, offset, len)]
        res = self.compound(ops)
        if res.status == NFS4_OK:
            res.lockid = res.resarray[-1].lock_stateid
        return res

    def lock_test(self, file, offset=0, len=0xffffffffffffffff, type=WRITE_LT,
                  tester=b"tester"):
        ops = self.use_obj(file)
        ops += [op.lockt(type, offset, len, lock_owner4(self.clientid, tester))]
        return self.compound(ops)

    def close_file(self, owner, fh, stateid, seqid=None):
        ops = [] if fh is None else [op.putfh(fh)]
        ops += [op.close(0, stateid)]
        return self.compound(ops)

    def commit_file(self, file, offset=0, count=0):
        return self.compound(self.use_obj(file) + [op.commit(offset, count)])

    def maketree(self, tree, root=None, owner=None):
        if owner is None:
            owner = tree[0]
            if type(owner) is list:
                owner = owner[0]
        if root is None:
            root = self.homedir
            tree = [tree]
        for obj in tree:
            if type(obj) is list:
                res = self.create_obj(root + [obj[0]])
                check(res)
                self.maketree(obj[1:], root + [obj[0]], owner)
            else:
                self.create_confirm(owner, root + [obj])

def _getname(owner, path):
    if path is None:
        return owner
    return b'/' + b'/'.join(path)
