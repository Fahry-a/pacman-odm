self.description = "download sync database and package over HTTP"
self.require_capability("downloader")

p1 = self.addpkg2db('sync', pmpkg('pkg1'))

self.db['sync'].syncdir = False
url = self.add_simple_http_server({
    '/sync.db': {'file': self.db['sync'].dbfile},
    '/{}'.format(p1.filename()): p1.makepkg_bytes(),
})
self.db['sync'].option['Server'] = [url]

self.args = '-Syy pkg1'

self.addrule("PACMAN_RETCODE=0")
self.addrule("PKG_EXIST=pkg1")
self.addrule("CACHE_EXISTS=pkg1|1.0-1")
