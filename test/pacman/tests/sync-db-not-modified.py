self.description = "keep the cached sync database when the server reports it unmodified"
self.require_capability("downloader")

p1 = self.addpkg2db('sync', pmpkg('pkg1'))

self.db['sync'].syncdir = False
url = self.add_simple_http_server({
    # only valid when the request carries If-Modified-Since
    '/sync.db': {
        'body': 'not a pacman database',
        'last-modified': 1000000000,
    },
})
self.db['sync'].option['Server'] = [url]

self.args = '-Sy'

self.addrule("PACMAN_RETCODE=0")
