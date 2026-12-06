#  Copyright (c) 2020-2025 Pacman Development Team <pacman-dev@lists.archlinux.org>
#
#  This program is free software; you can redistribute it and/or modify
#  it under the terms of the GNU General Public License as published by
#  the Free Software Foundation; either version 2 of the License, or
#  (at your option) any later version.
#
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#  GNU General Public License for more details.
#
#  You should have received a copy of the GNU General Public License
#  along with this program.  If not, see <http://www.gnu.org/licenses/>.

import email.utils
import http
import http.server
import sys
import re

class pmHTTPServer(http.server.ThreadingHTTPServer):
    pass

class pmHTTPRequestHandler(http.server.BaseHTTPRequestHandler):
    """BaseHTTPRequestHandler subclass with helper methods and common setup"""

    protocol_version = "HTTP/1.1"
    logfile = sys.stderr

    def respond(self, response, headers={}, code=200):
        self.send_response(code)
        for header, value in headers.items():
            self.send_header(header, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(response)

    def parse_range_bytes(self, text):
        parser = re.compile(r'^bytes=(\d+)-(\d+)?$')
        if m := parser.match(text):
            return map(lambda d: None if d is None else int(d), m.groups())
        else:
            raise ValueError("Unrecognized Range value")

    def respond_bytes(self, response, headers={}, code=200):
        headers = headers.copy()
        range_header = self.headers.get('Range')
        if code == 200 and range_header and self.command == 'GET':
            (start, end) = self.parse_range_bytes(range_header)
            total = len(response)
            if end is None or end >= total:
                end = total - 1
            if start >= total:
                self.respond(b'', {'Content-Range': 'bytes */%d' % total}, 416)
                return
            code = 206
            response = response[start:end + 1]
            headers.setdefault('Content-Range',
                    'bytes %d-%d/%d' % (start, end, total))
        if code == 304:
            self.respond(b'', headers, code)
            return
        headers.setdefault('Accept-Ranges', 'bytes')
        headers.setdefault('Content-Type', "application/octet-stream")
        headers.setdefault('Content-Length', str(len(response)))
        self.respond(response, headers, code)

    def respond_string(self, response, headers={}, code=200):
        headers = headers.copy()
        headers.setdefault('Content-Type', 'text/plain; charset=utf-8')
        self.respond_bytes(response.encode('UTF-8'), headers, code)

    def log_message(self, format, *args):
        if callable(self.logfile):
            self.logfile = self.logfile()
        self.logfile.write("%s - - [%s] %s\n" %
                (self.address_string(),
                self.log_date_time_string(),
                format%args))

class pmStringHTTPRequestHandler(pmHTTPRequestHandler):
    """pmHTTPRequestHandler subclass to respond with simple string messages"""

    responses = dict()

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        response = self.responses.get(self.path, self.responses.get(''))
        if response is None:
            self.send_error(http.HTTPStatus.NOT_FOUND);
            return
        if isinstance(response, dict):
            headers = response.get('headers', {})
            code = response.get('code', 200)
            body = response.get('body', '')
            if 'file' in response:
                with open(response['file'], 'rb') as fd:
                    body = fd.read()
            if isinstance(body, str):
                body = body.encode('UTF-8')
            last_modified = response.get('last-modified')
            if last_modified is not None:
                headers.setdefault('Last-Modified',
                        email.utils.formatdate(last_modified, usegmt=True))
                modified_since = None
                try:
                    modified_since = email.utils.parsedate_to_datetime(
                            self.headers.get('If-Modified-Since', ''))
                except (TypeError, ValueError):
                    pass
                if modified_since is not None and \
                        modified_since.timestamp() >= last_modified:
                    code = 304
                    body = b''
            self.respond_bytes(body, headers=headers, code=code)
        elif isinstance(response, bytes):
            self.respond_bytes(response)
        else:
            self.respond_string(response)
