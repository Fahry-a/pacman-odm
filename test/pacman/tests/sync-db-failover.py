self.description = "sync database failover across servers"
self.require_capability("downloader")

p1 = self.addpkg2db('sync', pmpkg('pkg1'))

self.db['sync'].syncdir = False
broken = self.add_simple_http_server({'': {'code': 404}})
good = self.add_simple_http_server({
    '/sync.db': {'file': self.db['sync'].dbfile},
    '/{}'.format(p1.filename()): p1.makepkg_bytes(),
})
self.db['sync'].option['Server'] = [broken, good]

self.args = '-Syy pkg1'

self.addrule("PACMAN_RETCODE=0")
self.addrule("PKG_EXIST=pkg1")
