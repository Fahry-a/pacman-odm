/*
 *  dload.c
 *
 *  Copyright (c) 2006-2025 Pacman Development Team <pacman-dev@lists.archlinux.org>
 *  Copyright (c) 2002-2006 by Judd Vinet <jvinet@zeroflux.org>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h> /* setsockopt, SO_KEEPALIVE */
#include <sys/time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <dirent.h>
#include <pwd.h>

#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h> /* IPPROTO_TCP */
#endif
#ifdef HAVE_NETINET_TCP_H
#include <netinet/tcp.h> /* TCP_KEEPINTVL, TCP_KEEPIDLE */
#endif

#ifdef HAVE_LIBCURL
#include <curl/curl.h>
#endif

/* libalpm */
#include "dload.h"
#include "alpm_list.h"
#include "alpm.h"
#include "log.h"
#include "util.h"
#include "handle.h"
#include "sandbox.h"

#ifdef HAVE_ODM
#include "odm_pacman.h"
static void mark_odm_payloads(alpm_handle_t *handle, alpm_list_t *payloads);
static int download_payloads(alpm_handle_t *handle, alpm_list_t *payloads,
		const char *localpath);
#endif

#ifdef HAVE_ODM
static int payload_http_url(const char *url)
{
	return url && (strncmp(url, "http://", 7) == 0 || strncmp(url, "https://", 8) == 0);
}

static int payload_is_file_url(const char *url)
{
	return url && strncmp(url, "file://", 7) == 0;
}

static int hex_value(char c)
{
	if(c >= '0' && c <= '9') return c - '0';
	if(c >= 'a' && c <= 'f') return c - 'a' + 10;
	if(c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static char *decode_url_path(const char *path)
{
	char *decoded = strdup(path);
	size_t read = 0, written = 0;
	if(!decoded) return NULL;
	while(decoded[read]) {
		if(decoded[read] == '%' && hex_value(decoded[read + 1]) >= 0 && hex_value(decoded[read + 2]) >= 0) {
			decoded[written++] = (char)((hex_value(decoded[read + 1]) << 4) | hex_value(decoded[read + 2]));
			read += 3;
		} else {
			decoded[written++] = decoded[read++];
		}
	}
	decoded[written] = '\0';
	return decoded;
}

#endif /* HAVE_ODM */

static const char *get_filename(const char *url)
{
	char *filename = strrchr(url, '/');
	if(filename != NULL) {
		return filename + 1;
	}

	/* no slash found, it's a filename */
	return url;
}

/* prefix to avoid possible future clash with getumask(3) */
static mode_t _getumask(void)
{
	mode_t mask = umask(0);
	umask(mask);
	return mask;
}

static int finalize_download_file(const char *filename)
{
	struct stat st;
	uid_t myuid = getuid();
	ASSERT(filename != NULL, return -1);
	ASSERT(stat(filename, &st) == 0, return -1);
	if(st.st_size == 0) {
		unlink(filename);
                return 1;
	}
	if(myuid == 0) {
		ASSERT(chown(filename, 0, 0) != -1, return -1);
	}
	ASSERT(chmod(filename, ~(_getumask()) & 0666) != -1, return -1);
	return 0;
}

static FILE *create_tempfile(struct dload_payload *payload, const char *localpath)
{
	int fd;
	FILE *fp;
	char *randpath;
	size_t len;

	/* create a random filename, which is opened with O_EXCL */
	len = strlen(localpath) + 14 + 1;
	MALLOC(randpath, len, RET_ERR(payload->handle, ALPM_ERR_MEMORY, NULL));
	snprintf(randpath, len, "%salpmtmp.XXXXXX", localpath);
	if((fd = mkstemp(randpath)) == -1 ||
			fchmod(fd, ~(_getumask()) & 0666) ||
			!(fp = fdopen(fd, payload->tempfile_openmode))) {
		unlink(randpath);
		close(fd);
		_alpm_log(payload->handle, ALPM_LOG_ERROR,
				_("failed to create temporary file for download\n"));
		free(randpath);
		return NULL;
	}
	/* fp now points to our alpmtmp.XXXXXX */
	free(payload->tempfile_name);
	payload->tempfile_name = randpath;
	free(payload->remote_name);
	STRDUP(payload->remote_name, strrchr(randpath, '/') + 1,
			fclose(fp); RET_ERR(payload->handle, ALPM_ERR_MEMORY, NULL));

	return fp;
}


#ifdef HAVE_LIBCURL

/* RFC1123 states applications should support this length */
#define HOSTNAME_SIZE 256

static int curl_add_payload(alpm_handle_t *handle, CURLM *curlm,
	struct dload_payload *payload);
static int curl_gethost(const char *url, char *buffer, size_t buf_len);

/* number of "soft" errors required to blacklist a server, set to 0 to disable
 * server blacklisting */
const int server_error_limit = 3;

struct server_error_count {
	char server[HOSTNAME_SIZE];
	int errors;
};

static struct server_error_count *find_server_errors(alpm_handle_t *handle, const char *server)
{
	alpm_list_t *i;
	struct server_error_count *h;
	char hostname[HOSTNAME_SIZE];
	/* key off the hostname because a host may serve multiple repos under
	 * different url's and errors are likely to be host-wide */
	if(curl_gethost(server, hostname, sizeof(hostname)) != 0) {
		return NULL;
	}
	for(i = handle->server_errors; i; i = i->next) {
		h = i->data;
		if(strcmp(hostname, h->server) == 0) {
			return h;
		}
	}
	if((h = calloc(sizeof(struct server_error_count), 1))
			&& alpm_list_append(&handle->server_errors, h)) {
		strcpy(h->server, hostname);
		h->errors = 0;
		return h;
	} else {
		free(h);
		return NULL;
	}
}

/* skip for hard errors or too many soft errors */
static int should_skip_server(alpm_handle_t *handle, const char *server)
{
	struct server_error_count *h;
	if(server_error_limit && (h = find_server_errors(handle, server)) ) {
		return h->errors < 0 || h->errors >= server_error_limit;
	}
	return 0;
}

/* only skip for hard errors */
static int should_skip_cache_server(alpm_handle_t *handle, const char *server)
{
	struct server_error_count *h;
	if(server_error_limit && (h = find_server_errors(handle, server)) ) {
		return h->errors < 0;
	}
	return 0;
}

/* block normal servers after too many errors */
static void server_soft_error(alpm_handle_t *handle, const char *server)
{
	struct server_error_count *h;
	if(server_error_limit
			&& (h = find_server_errors(handle, server))
			&& !should_skip_server(handle, server) ) {
		h->errors++;

		if(should_skip_server(handle, server)) {
			_alpm_log(handle, ALPM_LOG_WARNING,
					_("too many errors from %s, skipping for the remainder of this transaction\n"),
					h->server);
		}
	}
}

/* immediate block for both servers and cache servers */
static void server_hard_error(alpm_handle_t *handle, const char *server)
{
	struct server_error_count *h;
	if(server_error_limit && (h = find_server_errors(handle, server))) {
		if(h->errors != -1) {
			/* always set even if already skipped for soft errors
			 * to disable cache servers too */
			h->errors = -1;

			_alpm_log(handle, ALPM_LOG_WARNING,
					_("fatal error from %s, skipping for the remainder of this transaction\n"),
					h->server);
		}
	}
}

static const char *payload_next_server(struct dload_payload *payload)
{
	while(payload->cache_servers
			&& should_skip_cache_server(payload->handle, payload->cache_servers->data)) {
		payload->cache_servers = payload->cache_servers->next;
	}
	if(payload->cache_servers) {
		const char *server = payload->cache_servers->data;
		payload->cache_servers = payload->cache_servers->next;
		payload->request_errors_ok = 1;
		return server;
	}
	while(payload->servers
			&& should_skip_server(payload->handle, payload->servers->data)) {
		payload->servers = payload->servers->next;
	}
	if(payload->servers) {
		const char *server = payload->servers->data;
		payload->servers = payload->servers->next;
		payload->request_errors_ok = payload->errors_ok;
		return server;
	}
	return NULL;
}

enum {
	ABORT_OVER_MAXFILESIZE = 1,
};

static int dload_interrupted;

static int dload_progress_cb(void *file, curl_off_t dltotal, curl_off_t dlnow,
		curl_off_t UNUSED ultotal, curl_off_t UNUSED ulnow)
{
	struct dload_payload *payload = (struct dload_payload *)file;
	off_t current_size, total_size;
	alpm_download_event_progress_t cb_data = {0};

	/* avoid displaying progress bar for redirects with a body */
	if(payload->respcode >= 300) {
		return 0;
	}

	/* SIGINT sent, abort by alerting curl */
	if(dload_interrupted) {
		return 1;
	}

	if(dlnow < 0 || dltotal <= 0 || dlnow > dltotal) {
		/* bogus values : stop here */
		return 0;
	}

	current_size = payload->initial_size + dlnow;

	/* is our filesize still under any set limit? */
	if(payload->max_size && current_size > payload->max_size) {
		dload_interrupted = ABORT_OVER_MAXFILESIZE;
		return 1;
	}

	/* none of what follows matters if the front end has no callback */
	if(payload->handle->dlcb == NULL) {
		return 0;
	}

	total_size = payload->initial_size + dltotal;

	if(payload->prevprogress == total_size) {
		return 0;
	}

	/* do NOT include initial_size since it wasn't part of the package's
	 * download_size (nor included in the total download size callback) */
	cb_data.total = dltotal;
	cb_data.downloaded = dlnow;
	cb_data.connections = 1;
	payload->handle->dlcb(payload->handle->dlcb_ctx,
			payload->remote_name, ALPM_DOWNLOAD_PROGRESS, &cb_data);
	payload->prevprogress = current_size;

	return 0;
}

static int curl_gethost(const char *url, char *buffer, size_t buf_len)
{
	size_t hostlen;
	char *p, *q;

	if(strncmp(url, "file://", 7) == 0) {
		p = _("disk");
		hostlen = strlen(p);
	} else {
		p = strstr(url, "//");
		if(!p) {
			return 1;
		}
		p += 2; /* jump over the found // */
		hostlen = strcspn(p, "/");

		/* there might be a user:pass@ on the URL. hide it. avoid using memrchr()
		 * for portability concerns. */
		q = p + hostlen;
		while(--q > p) {
			if(*q == '@') {
				break;
			}
		}
		if(*q == '@' && p != q) {
			hostlen -= q - p + 1;
			p = q + 1;
		}
	}

	if(hostlen > buf_len - 1) {
		/* buffer overflow imminent */
		return 1;
	}
	memcpy(buffer, p, hostlen);
	buffer[hostlen] = '\0';

	return 0;
}

static int utimes_long(const char *path, long seconds)
{
	if(seconds != -1) {
		struct timeval tv[2] = {
			{ .tv_sec = seconds, },
			{ .tv_sec = seconds, },
		};
		return utimes(path, tv);
	}
	return 0;
}

static size_t dload_parseheader_cb(void *ptr, size_t size, size_t nmemb, void *user)
{
	size_t realsize = size * nmemb;
	struct dload_payload *payload = (struct dload_payload *)user;
	long respcode;
	(void) ptr;

	curl_easy_getinfo(payload->curl, CURLINFO_RESPONSE_CODE, &respcode);
	if(payload->respcode != respcode) {
		payload->respcode = respcode;
	}

	return realsize;
}

static void curl_set_handle_opts(CURL *curl, struct dload_payload *payload)
{
	alpm_handle_t *handle = payload->handle;
	const char *useragent = getenv("HTTP_USER_AGENT");
	struct stat st;

	/* the curl_easy handle is initialized with the alpm handle, so we only need
	 * to reset the handle's parameters for each time it's used. */
	curl_easy_reset(curl);
	curl_easy_setopt(curl, CURLOPT_URL, payload->fileurl);
	curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, payload->error_buffer);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
	curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 10L);
	curl_easy_setopt(curl, CURLOPT_FILETIME, 1L);
	curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, dload_progress_cb);
	curl_easy_setopt(curl, CURLOPT_XFERINFODATA, (void *)payload);
	if(!handle->disable_dl_timeout) {
		curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
		curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 10L);
	}
	curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, dload_parseheader_cb);
	curl_easy_setopt(curl, CURLOPT_HEADERDATA, (void *)payload);
	curl_easy_setopt(curl, CURLOPT_NETRC, CURL_NETRC_OPTIONAL);
	curl_easy_setopt(curl, CURLOPT_TCP_KEEPALIVE, 1L);
	curl_easy_setopt(curl, CURLOPT_TCP_KEEPIDLE, 60L);
	curl_easy_setopt(curl, CURLOPT_TCP_KEEPINTVL, 60L);
	curl_easy_setopt(curl, CURLOPT_HTTPAUTH, CURLAUTH_ANY);
	curl_easy_setopt(curl, CURLOPT_PRIVATE, (void *)payload);

	_alpm_log(handle, ALPM_LOG_DEBUG, "%s: url is %s\n",
		payload->remote_name, payload->fileurl);

	if(payload->max_size) {
		_alpm_log(handle, ALPM_LOG_DEBUG, "%s: maxsize %jd\n",
				payload->remote_name, (intmax_t)payload->max_size);
		curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE,
				(curl_off_t)payload->max_size);
	}

	if(useragent != NULL) {
		curl_easy_setopt(curl, CURLOPT_USERAGENT, useragent);
	}

	if(!payload->force && payload->mtime_existing_file) {
		/* start from scratch, but only download if our local is out of date. */
		curl_easy_setopt(curl, CURLOPT_TIMECONDITION, CURL_TIMECOND_IFMODSINCE);
		curl_easy_setopt(curl, CURLOPT_TIMEVALUE, payload->mtime_existing_file);
		_alpm_log(handle, ALPM_LOG_DEBUG,
				"%s: using time condition %ld\n",
				payload->remote_name, (long)payload->mtime_existing_file);
	} else if(stat(payload->tempfile_name, &st) == 0 && payload->allow_resume) {
		/* a previous partial download exists, resume from end of file. */
		payload->tempfile_openmode = "ab";
		curl_easy_setopt(curl, CURLOPT_RESUME_FROM_LARGE, (curl_off_t)st.st_size);
		_alpm_log(handle, ALPM_LOG_DEBUG,
				"%s: tempfile found, attempting continuation from %jd bytes\n",
				payload->remote_name, (intmax_t)st.st_size);
		payload->initial_size = st.st_size;
	}
}

/* Return 0 if retry was successful, -1 otherwise */
static int curl_retry_next_server(CURLM *curlm, CURL *curl, struct dload_payload *payload)
{
	const char *server = NULL;
	size_t len;
	struct stat st;
	alpm_handle_t *handle = payload->handle;

	if((server = payload_next_server(payload)) == NULL) {
		_alpm_log(payload->handle, ALPM_LOG_DEBUG,
				"%s: no more servers to retry\n", payload->remote_name);
		return -1;
	}

	/* regenerate a new fileurl */
	FREE(payload->fileurl);
	len = strlen(server) + strlen(payload->filepath) + 2;
	MALLOC(payload->fileurl, len, RET_ERR(handle, ALPM_ERR_MEMORY, -1));
	snprintf(payload->fileurl, len, "%s/%s", server, payload->filepath);
	_alpm_log(handle, ALPM_LOG_DEBUG,
			"%s: retrying from %s\n",
			payload->remote_name, payload->fileurl);

	fflush(payload->localf);

	if(payload->allow_resume && stat(payload->tempfile_name, &st) == 0) {
		/* a previous partial download exists, resume from end of file. */
		payload->tempfile_openmode = "ab";
		curl_easy_setopt(curl, CURLOPT_RESUME_FROM_LARGE, (curl_off_t)st.st_size);
		_alpm_log(handle, ALPM_LOG_DEBUG,
				"%s: tempfile found, attempting continuation from %jd bytes\n",
				payload->remote_name, (intmax_t)st.st_size);
		payload->initial_size = st.st_size;
	} else {
		/* we keep the file for a new retry but remove its data if any */
		if(ftruncate(fileno(payload->localf), 0)) {
			RET_ERR(handle, ALPM_ERR_SYSTEM, -1);
		}
		fseek(payload->localf, 0, SEEK_SET);
	}

	if(handle->dlcb) {
		alpm_download_event_retry_t cb_data;
		cb_data.resume = payload->allow_resume;
		handle->dlcb(handle->dlcb_ctx, payload->remote_name, ALPM_DOWNLOAD_RETRY, &cb_data);
	}

	/* Set curl with the new URL */
	curl_easy_setopt(curl, CURLOPT_URL, payload->fileurl);

	curl_multi_remove_handle(curlm, curl);
	curl_multi_add_handle(curlm, curl);

	return 0;
}

/* Returns 2 if download retry happened
 * Returns 1 if the file is up-to-date
 * Returns 0 if current payload is completed successfully
 * Returns -1 if an error happened for a required file
 * Returns -2 if an error happened for an optional file
 */
static int curl_check_finished_download(alpm_handle_t *handle, CURLM *curlm, CURLMsg *msg,
		int *active_downloads_num)
{
	struct dload_payload *payload = NULL;
	CURL *curl = msg->easy_handle;
	CURLcode curlerr;
	char *effective_url;
	long timecond;
	curl_off_t remote_size;
	curl_off_t bytes_dl = 0;
	long remote_time = -1;
	struct stat st;
	char hostname[HOSTNAME_SIZE];
	int ret = -1;

	curlerr = curl_easy_getinfo(curl, CURLINFO_PRIVATE, &payload);
	ASSERT(curlerr == CURLE_OK, RET_ERR(handle, ALPM_ERR_LIBCURL, -1));

	curl_gethost(payload->fileurl, hostname, sizeof(hostname));
	curlerr = msg->data.result;
	_alpm_log(handle, ALPM_LOG_DEBUG, "%s: %s returned result %d from transfer\n",
			payload->remote_name, "curl", curlerr);

	/* was it a success? */
	switch(curlerr) {
		case CURLE_OK:
			/* get http/ftp response code */
			_alpm_log(handle, ALPM_LOG_DEBUG, "%s: response code %ld\n",
					payload->remote_name, payload->respcode);
			if(payload->respcode >= 400) {
				if(!payload->request_errors_ok) {
					handle->pm_errno = ALPM_ERR_RETRIEVE;
					/* non-translated message is same as libcurl */
					snprintf(payload->error_buffer, sizeof(payload->error_buffer),
							"The requested URL returned error: %ld", payload->respcode);
					_alpm_log(handle, ALPM_LOG_ERROR,
							_("failed retrieving file '%s' from %s : %s\n"),
							payload->remote_name, hostname, payload->error_buffer);
					server_soft_error(handle, payload->fileurl);
				}

				fflush(payload->localf);
				if(fstat(fileno(payload->localf), &st) == 0 && st.st_size != payload->initial_size) {
					/* an html error page was written to the file, reset it */
					if(ftruncate(fileno(payload->localf), payload->initial_size)) {
						RET_ERR(handle, ALPM_ERR_SYSTEM, -1);
					}
					fseek(payload->localf, payload->initial_size, SEEK_SET);
				}

				if(curl_retry_next_server(curlm, curl, payload) == 0) {
					(*active_downloads_num)++;
					return 2;
				} else {
					payload->unlink_on_fail = 1;
					goto cleanup;
				}
			}
			break;
		case CURLE_ABORTED_BY_CALLBACK:
			/* handle the interrupt accordingly */
			if(dload_interrupted == ABORT_OVER_MAXFILESIZE) {
				curlerr = CURLE_FILESIZE_EXCEEDED;
				payload->unlink_on_fail = 1;
				handle->pm_errno = ALPM_ERR_LIBCURL;
				_alpm_log(handle, ALPM_LOG_ERROR,
						_("failed retrieving file '%s' from %s : expected download size exceeded\n"),
						payload->remote_name, hostname);
				server_soft_error(handle, payload->fileurl);
			}
			goto cleanup;
		case CURLE_COULDNT_RESOLVE_HOST:
			handle->pm_errno = ALPM_ERR_SERVER_BAD_URL;
			_alpm_log(handle, ALPM_LOG_ERROR,
					_("failed retrieving file '%s' from %s : %s\n"),
					payload->remote_name, hostname, payload->error_buffer);
			server_hard_error(handle, payload->fileurl);
			if(curl_retry_next_server(curlm, curl, payload) == 0) {
				(*active_downloads_num)++;
				return 2;
			} else {
				goto cleanup;
			}
		default:
			if(!payload->request_errors_ok) {
				handle->pm_errno = ALPM_ERR_LIBCURL;
				_alpm_log(handle, ALPM_LOG_ERROR,
						_("failed retrieving file '%s' from %s : %s\n"),
						payload->remote_name, hostname, payload->error_buffer);
				server_soft_error(handle, payload->fileurl);
			} else {
				_alpm_log(handle, ALPM_LOG_DEBUG,
						"failed retrieving file '%s' from %s : %s\n",
						payload->remote_name, hostname, payload->error_buffer);
			}
			if(curl_retry_next_server(curlm, curl, payload) == 0) {
				(*active_downloads_num)++;
				return 2;
			} else {
				/* delete zero length downloads */
				if(fstat(fileno(payload->localf), &st) == 0 && st.st_size == 0) {
					payload->unlink_on_fail = 1;
				}
				goto cleanup;
			}
	}

	/* retrieve info about the state of the transfer */
	curl_easy_getinfo(curl, CURLINFO_FILETIME, &remote_time);
	curl_easy_getinfo(curl, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T, &remote_size);
	curl_easy_getinfo(curl, CURLINFO_SIZE_DOWNLOAD_T, &bytes_dl);
	curl_easy_getinfo(curl, CURLINFO_CONDITION_UNMET, &timecond);
	curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &effective_url);

	/* Let's check if client requested downloading accompanion *.sig file */
	if(!payload->signature && payload->download_signature && curlerr == CURLE_OK && payload->respcode < 400) {
		struct dload_payload *sig = NULL;
		char *url = payload->fileurl;
		char *_effective_filename;
		const char *effective_filename;
		char *query;
		const char *dbext = alpm_option_get_dbext(handle);
		const char* realname = payload->destfile_name ? payload->destfile_name : payload->tempfile_name;
		int len;

		STRDUP(_effective_filename, effective_url, GOTO_ERR(handle, ALPM_ERR_MEMORY, cleanup));
		effective_filename = get_filename(_effective_filename);
		query = strrchr(effective_filename, '?');

		if(query) {
			query[0] = '\0';
		}

		/* Only use the effective url for sig downloads if the effective_url contains .dbext or .pkg */
		if(strstr(effective_filename, dbext) || strstr(effective_filename, ".pkg")) {
			url = effective_url;
		}

		free(_effective_filename);

		len = strlen(url) + 5;
		CALLOC(sig, 1, sizeof(*sig), GOTO_ERR(handle, ALPM_ERR_MEMORY, cleanup));
		MALLOC(sig->fileurl, len, FREE(sig); GOTO_ERR(handle, ALPM_ERR_MEMORY, cleanup));
		snprintf(sig->fileurl, len, "%s.sig", url);

		int remote_name_len = strlen(payload->remote_name) + 5;
		MALLOC(sig->remote_name, remote_name_len, _alpm_dload_payload_reset(sig);
			FREE(sig); GOTO_ERR(handle, ALPM_ERR_MEMORY, cleanup));
		snprintf(sig->remote_name, remote_name_len, "%s.sig", payload->remote_name);

		/* force the filename to be realname + ".sig" */
		int destfile_name_len = strlen(realname) + 5;
		MALLOC(sig->destfile_name, destfile_name_len, _alpm_dload_payload_reset(sig);
				FREE(sig); GOTO_ERR(handle, ALPM_ERR_MEMORY, cleanup));
		snprintf(sig->destfile_name, destfile_name_len, "%s.sig", realname);

		int tempfile_name_len = strlen(realname) + 10;
		MALLOC(sig->tempfile_name, tempfile_name_len, _alpm_dload_payload_reset(sig);
				FREE(sig); GOTO_ERR(handle, ALPM_ERR_MEMORY, cleanup));
		snprintf(sig->tempfile_name, tempfile_name_len, "%s.sig.part", realname);


		sig->signature = 1;
		sig->handle = handle;
		sig->force = payload->force;
		sig->unlink_on_fail = payload->unlink_on_fail;
		sig->errors_ok = payload->signature_optional;
		/* set hard upper limit of 16KiB */
		sig->max_size = 16 * 1024;

		curl_add_payload(handle, curlm, sig);
		(*active_downloads_num)++;
	}

	/* time condition was met and we didn't download anything. we need to
	 * clean up the 0 byte .part file that's left behind. */
	if(timecond == 1 && bytes_dl == 0) {
		_alpm_log(handle, ALPM_LOG_DEBUG, "%s: file met time condition\n",
			payload->remote_name);
		ret = 1;
		unlink(payload->tempfile_name);
		goto cleanup;
	}

	/* remote_size isn't necessarily the full size of the file, just what the
	 * server reported as remaining to download. compare it to what curl reported
	 * as actually being transferred during curl_easy_perform() */
	if(remote_size != -1 && bytes_dl != -1 &&
			bytes_dl != remote_size) {
		_alpm_log(handle, ALPM_LOG_ERROR, _("%s appears to be truncated: %jd/%jd bytes\n"),
				payload->remote_name, (intmax_t)bytes_dl, (intmax_t)remote_size);
		GOTO_ERR(handle, ALPM_ERR_RETRIEVE, cleanup);
	}

	ret = 0;

cleanup:
	/* disconnect relationships from the curl handle for things that might go out
	 * of scope, but could still be touched on connection teardown. This really
	 * only applies to FTP transfers. */
	curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 1L);
	curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, (char *)NULL);
	if(payload->localf != NULL) {
		fclose(payload->localf);
		payload->localf = NULL;
		utimes_long(payload->tempfile_name, remote_time);
	}

	if(ret == 0) {
		if(payload->destfile_name) {
			if(rename(payload->tempfile_name, payload->destfile_name)) {
				_alpm_log(handle, ALPM_LOG_ERROR, _("could not rename %s to %s (%s)\n"),
						payload->tempfile_name, payload->destfile_name, strerror(errno));
				ret = -1;
			}
		}
	}

	if((ret == -1 || dload_interrupted) && payload->unlink_on_fail &&
			payload->tempfile_name) {
		unlink(payload->tempfile_name);
	}

	if(handle->dlcb) {
		alpm_download_event_completed_t cb_data = {0};
		cb_data.total = bytes_dl;
		cb_data.result = ret;
		handle->dlcb(handle->dlcb_ctx, payload->remote_name, ALPM_DOWNLOAD_COMPLETED, &cb_data);
	}

	curl_multi_remove_handle(curlm, curl);
	curl_easy_cleanup(curl);
	payload->curl = NULL;

	FREE(payload->fileurl);

	if(ret == -1 && payload->errors_ok) {
		ret = -2;
	}

	if(payload->signature) {
		/* free signature payload memory that was allocated earlier in dload.c */
		_alpm_dload_payload_reset(payload);
		FREE(payload);
	}

	return ret;
}

/* Returns 0 in case if a new download transaction has been successfully started
 * Returns -1 if am error happened while starting a new download
 */
static int curl_add_payload(alpm_handle_t *handle, CURLM *curlm,
		struct dload_payload *payload)
{
	size_t len;
	CURL *curl = NULL;
	char hostname[HOSTNAME_SIZE];
	int ret = -1;

	curl = curl_easy_init();
	payload->curl = curl;

	if(payload->fileurl) {
		ASSERT(!payload->servers, GOTO_ERR(handle, ALPM_ERR_WRONG_ARGS, cleanup));
		ASSERT(!payload->filepath, GOTO_ERR(handle, ALPM_ERR_WRONG_ARGS, cleanup));
		payload->request_errors_ok = payload->errors_ok;
	} else {
		const char *server = payload_next_server(payload);

		ASSERT(server, GOTO_ERR(handle, ALPM_ERR_SERVER_NONE, cleanup));
		ASSERT(payload->filepath, GOTO_ERR(handle, ALPM_ERR_WRONG_ARGS, cleanup));

		len = strlen(server) + strlen(payload->filepath) + 2;
		MALLOC(payload->fileurl, len, GOTO_ERR(handle, ALPM_ERR_MEMORY, cleanup));
		snprintf(payload->fileurl, len, "%s/%s", server, payload->filepath);
	}

	payload->tempfile_openmode = "wb";
	if(curl_gethost(payload->fileurl, hostname, sizeof(hostname)) != 0) {
		_alpm_log(handle, ALPM_LOG_ERROR, _("url '%s' is invalid\n"), payload->fileurl);
		GOTO_ERR(handle, ALPM_ERR_SERVER_BAD_URL, cleanup);
	}

	curl_set_handle_opts(curl, payload);

	if(payload->max_size == payload->initial_size && payload->max_size != 0) {
		/* .part file is complete */
		ret = 0;
		goto cleanup;
	}

	if(payload->localf == NULL) {
		payload->localf = fopen(payload->tempfile_name, payload->tempfile_openmode);
		if(payload->localf == NULL) {
			_alpm_log(handle, ALPM_LOG_ERROR,
					_("could not open file %s: %s\n"),
					payload->tempfile_name, strerror(errno));
			GOTO_ERR(handle, ALPM_ERR_RETRIEVE, cleanup);
		}
	}

	_alpm_log(handle, ALPM_LOG_DEBUG,
			"%s: opened tempfile for download: %s (%s)\n",
			payload->remote_name,
			payload->tempfile_name,
			payload->tempfile_openmode);

	curl_easy_setopt(curl, CURLOPT_WRITEDATA, payload->localf);
	curl_multi_add_handle(curlm, curl);

	if(handle->dlcb) {
		alpm_download_event_init_t cb_data = {.optional = payload->errors_ok};
		handle->dlcb(handle->dlcb_ctx, payload->remote_name, ALPM_DOWNLOAD_INIT, &cb_data);
	}

	return 0;

cleanup:
	curl_easy_cleanup(curl);
	return ret;
}

/*
 * Use to sort payloads by max size in descending order (largest -> smallest)
 */
static int compare_dload_payload_sizes(const void *left_ptr, const void *right_ptr)
{
	struct dload_payload *left, *right;
	off_t diff;

	left = (struct dload_payload *) left_ptr;
	right = (struct dload_payload *) right_ptr;

	diff = right->max_size - left->max_size;

	return (diff < 0) ? -1 : (diff > 0) ? 1 : 0;
}

/* Returns -1 if an error happened for a required file
 * Returns 0 if a payload was actually downloaded
 * Returns 1 if no files were downloaded and all errors were non-fatal
 */
static int curl_download_internal(alpm_handle_t *handle,
		alpm_list_t *payloads /* struct dload_payload */)
{
	int active_downloads_num = 0;
	int err = 0;
	int max_streams = handle->parallel_downloads;
	int updated = 0; /* was a file actually updated */
	CURLM *curlm = handle->curlm;
	size_t payloads_size = alpm_list_count(payloads);
	alpm_list_t *p;

	/* Sort payloads by package size */
	payloads = alpm_list_copy(payloads);
	payloads = alpm_list_msort(payloads, payloads_size, &compare_dload_payload_sizes);
	p = payloads;

	while(active_downloads_num > 0 || p) {
		CURLMcode mc;

		for(; active_downloads_num < max_streams && p; active_downloads_num++) {
			struct dload_payload *payload = p->data;

			if(curl_add_payload(handle, curlm, payload) == 0) {
				p = p->next;
			} else {
				/* The payload failed to start. Do not start any new downloads.
				 * Wait until all active downloads complete.
				 */
				_alpm_log(handle, ALPM_LOG_ERROR, _("failed to setup a download payload for %s\n"), payload->remote_name);
				p = NULL;
				err = -1;
			}
		}

		mc = curl_multi_perform(curlm, &active_downloads_num);
		if(mc == CURLM_OK) {
			mc = curl_multi_wait(curlm, NULL, 0, 1000, NULL);
		}

		if(mc != CURLM_OK) {
			_alpm_log(handle, ALPM_LOG_ERROR, _("curl returned error %d from transfer\n"), mc);
			p = NULL;
			err = -1;
		}
		while(true) {
			int msgs_left = 0;
			CURLMsg *msg = curl_multi_info_read(curlm, &msgs_left);
			if(!msg) {
				break;
			}
			if(msg->msg == CURLMSG_DONE) {
				int ret = curl_check_finished_download(handle, curlm, msg,
						&active_downloads_num);
				if(ret == -1) {
					/* if current payload failed to download then stop adding new payloads but wait for the
					 * current ones
					 */
					p = NULL;
					err = -1;
				} else if(ret == 0) {
					updated = 1;
				}
			} else {
				_alpm_log(handle, ALPM_LOG_ERROR, _("curl transfer error: %d\n"), msg->msg);
			}
		}
	}
	int ret = err ? -1 : updated ? 0 : 1;
	_alpm_log(handle, ALPM_LOG_DEBUG, "curl_download_internal return code is %d\n", ret);
	alpm_list_free(payloads);
	return ret;
}

#endif /* HAVE_LIBCURL */

#if defined(HAVE_LIBCURL) || defined(HAVE_ODM)

/* Download the requested files by launching a process inside a sandbox.
 * Returns -1 if an error happened for a required file
 * Returns 0 if a payload was actually downloaded
 * Returns 1 if no files were downloaded and all errors were non-fatal
 */
static int download_internal_sandboxed(alpm_handle_t *handle,
		alpm_list_t *payloads /* struct dload_payload */,
		const char *localpath,
		int *childsig)
{
	int pid, err = 0, ret = -1, callbacks_fd[2];
	sigset_t oldblock;
	struct sigaction sa_ign = { .sa_handler = SIG_IGN }, oldint, oldquit;
	_alpm_sandbox_callback_context callbacks_ctx;

	sigemptyset(&sa_ign.sa_mask);

	if(pipe(callbacks_fd) != 0) {
		return -1;
	}

	sigaction(SIGINT, &sa_ign, &oldint);
	sigaction(SIGQUIT, &sa_ign, &oldquit);
	sigaddset(&sa_ign.sa_mask, SIGCHLD);
	sigprocmask(SIG_BLOCK, &sa_ign.sa_mask, &oldblock);

	pid = fork();
	if(pid == -1) {
		/* fork failed, make sure errno is preserved after cleanup */
		err = errno;
	}

	/* child */
	if(pid == 0) {
		close(callbacks_fd[0]);
		fcntl(callbacks_fd[1], F_SETFD, FD_CLOEXEC);
		callbacks_ctx.callback_pipe = callbacks_fd[1];
		alpm_option_set_logcb(handle, _alpm_sandbox_cb_log, &callbacks_ctx);
		alpm_option_set_dlcb(handle, _alpm_sandbox_cb_dl, &callbacks_ctx);
		alpm_option_set_fetchcb(handle, NULL, NULL);
		alpm_option_set_eventcb(handle, NULL, NULL);
		alpm_option_set_questioncb(handle, NULL, NULL);
		alpm_option_set_progresscb(handle, NULL, NULL);

		/* restore default signal handling in the child */
		_alpm_reset_signals();
		/* ODM writes progress from worker threads; a closed callback pipe
		 * must not kill the download itself. */
		signal(SIGPIPE, SIG_IGN);

		/* cwd to the download directory */
		ret = chdir(localpath);
		if(ret != 0) {
			handle->pm_errno = ALPM_ERR_NOT_A_DIR;
			_alpm_log(handle, ALPM_LOG_ERROR, _("could not chdir to download directory %s\n"), localpath);
			ret = -1;
		} else {
			ret = alpm_sandbox_setup_child(handle, handle->sandboxuser, localpath, true);
			if (ret != 0) {
				_alpm_log(handle, ALPM_LOG_ERROR, _("switching to sandbox user '%s' failed!\n"), handle->sandboxuser);
				_Exit(2);
			}

#ifdef HAVE_ODM
			ret = download_payloads(handle, payloads, localpath);
#else
			ret = curl_download_internal(handle, payloads);
#endif
		}

		/* pass the result back to the parent */
		if(ret == 0) {
			/* a payload was actually downloaded */
			_Exit(0);
		}
		else if(ret == 1) {
			/* no files were downloaded and all errors were non-fatal */
			_Exit(1);
		}
		else {
			/* an error happened for a required file */
			_Exit(2);
		}
	}

	/* parent */
	close(callbacks_fd[1]);

	if(pid != -1)  {
		bool had_error = false;
		while(true) {
			_alpm_sandbox_callback_t callback_type;
			ssize_t got = read(callbacks_fd[0], &callback_type, sizeof(callback_type));
			if(got < 0 && errno == EINTR) {
				continue;
			}
			if(got < 0 || (size_t)got != sizeof(callback_type)) {
				had_error = true;
				break;
			}

			if(callback_type == ALPM_SANDBOX_CB_DOWNLOAD) {
				if(!_alpm_sandbox_process_cb_download(handle, callbacks_fd[0])) {
					had_error = true;
					break;
				}
			}
			else if(callback_type == ALPM_SANDBOX_CB_LOG) {
				if(!_alpm_sandbox_process_cb_log(handle, callbacks_fd[0])) {
					had_error = true;
					break;
				}
			}
		}


		if(had_error) {
			kill(pid, SIGTERM);
		}

		int wret;
		while((wret = waitpid(pid, &ret, 0)) == -1 && errno == EINTR);
		if(wret > 0) {
			if(WIFSIGNALED(ret)) {
				*childsig = WTERMSIG(ret);
			}
			if(!WIFEXITED(ret)) {
				/* the child did not terminate normally */
				handle->pm_errno = ALPM_ERR_RETRIEVE;
				ret = -1;
			}
			else {
				ret = WEXITSTATUS(ret);
				if(ret != 0) {
					if(ret == 2) {
						/* an error happened for a required file, or unexpected exit status */
						handle->pm_errno = ALPM_ERR_RETRIEVE;
						ret = -1;
					}
					else {
						handle->pm_errno = ALPM_ERR_RETRIEVE;
						ret = 1;
					}
				}
			}
		}
		else {
			/* waitpid failed */
			err = errno;
		}
	}

	close(callbacks_fd[0]);

	sigaction(SIGINT, &oldint, NULL);
	sigaction(SIGQUIT, &oldquit, NULL);
	sigprocmask(SIG_SETMASK, &oldblock, NULL);

	if(err) {
		errno = err;
		ret = -1;
	}
	return ret;
}

#endif

#ifdef HAVE_ODM

/* libalpm interface to ODM. ODM fetches every HTTP(S) payload, including
 * databases and signatures; file:// URLs are copied locally, so libalpm does
 * not need cURL to download anything. */

#define ODM_STATUS_FAILED 0
#define ODM_STATUS_DOWNLOADED 1
#define ODM_STATUS_NOT_MODIFIED 2

struct odm_dl_ctx {
	alpm_handle_t *handle;
};

struct odm_result {
	int status;
	int seen;
	long long bytes_done;
	long long total_size;
	int http_status;
	long remote_mtime;
	char *source_url;
	char *effective_url;
	char *error;
};

struct odm_job {
	struct dload_payload *payload;
	int owns_payload;
	char **urls;
	int url_count;
	struct odm_result result;
	int init_emitted;
};

struct odm_batch {
	struct odm_dl_ctx dl;
	struct odm_job *jobs;
	int *map; /* compact ODM index -> job index */
	int count;
};

static void odm_result_set_error(struct odm_result *result, const char *error)
{
	free(result->error);
	result->error = strdup(error ? error : "download failed");
	result->status = ODM_STATUS_FAILED;
	result->seen = 1;
}

static void odm_result_free(struct odm_result *result)
{
	free(result->source_url);
	free(result->effective_url);
	free(result->error);
	*result = (struct odm_result){0};
}

static void odm_job_clear(struct odm_job *job, int free_payload)
{
	int i;

	for(i = 0; job->urls && i < job->url_count; i++) {
		free(job->urls[i]);
	}
	free(job->urls);
	odm_result_free(&job->result);
	if(free_payload && job->owns_payload && job->payload) {
		_alpm_dload_payload_reset(job->payload);
		free(job->payload);
	}
	job->payload = NULL;
	job->urls = NULL;
	job->url_count = 0;
}

static void odm_dl_log_cb(const char *level, const char *msg, void *ctx)
{
	struct odm_batch *batch = ctx;
	if(batch && batch->dl.handle && level && msg) {
		_alpm_log(batch->dl.handle, ALPM_LOG_DEBUG, "odm [%s]: %s\n", level, msg);
	}
}

/* libalpm's UI treats INIT as "this transfer started". Emit it lazily so
 * queued jobs do not get a progress bar before ODM actually runs them. */
static void odm_job_init_event(alpm_handle_t *handle, struct odm_job *job)
{
	alpm_download_event_init_t cb_data;

	if(!handle->dlcb || !job->payload->remote_name || job->init_emitted) {
		return;
	}
	cb_data.optional = job->payload->errors_ok;
	handle->dlcb(handle->dlcb_ctx, job->payload->remote_name,
			ALPM_DOWNLOAD_INIT, &cb_data);
	job->init_emitted = 1;
}

static void odm_dl_progress_cb(int file_index, const char *url, int state,
		long long bytes_done, long long total_size, int connections, void *ctx)
{
	struct odm_batch *batch = ctx;
	struct odm_job *job;
	alpm_download_event_progress_t cb_data;

	(void)url;
	if(file_index < 0) {
		/* engine-wide total, not tied to a payload. The sandbox pipe
		 * protocol rejects empty filenames, so give it a placeholder. */
		if(batch && batch->dl.handle->dlcb) {
			batch->dl.handle->dlcb(batch->dl.handle->dlcb_ctx, "total",
					ALPM_DOWNLOAD_TOTAL_CONNECTIONS, &connections);
		}
		return;
	}
	if(!batch || !batch->dl.handle->dlcb || !batch->map) {
		return;
	}
	/* 1 = active, 3 = retrying; queued/completed states are not progress */
	if(state != 1 && state != 3) {
		return;
	}
	if(file_index < 0 || file_index >= batch->count) {
		return;
	}
	job = &batch->jobs[batch->map[file_index]];
	if(!job->payload->remote_name) {
		return;
	}
	odm_job_init_event(batch->dl.handle, job);
	cb_data.downloaded = (off_t)bytes_done;
	cb_data.total = total_size > 0 ? (off_t)total_size : 0;
	cb_data.connections = connections;
	batch->dl.handle->dlcb(batch->dl.handle->dlcb_ctx, job->payload->remote_name,
			ALPM_DOWNLOAD_PROGRESS, &cb_data);
}

static void odm_dl_complete_cb(int file_index, int status, long long bytes_done,
		long long total_size, int http_status, long long remote_mtime,
		const char *source_url, const char *effective_url, const char *error,
		void *ctx)
{
	struct odm_batch *batch = ctx;
	struct odm_result *result;

	if(!batch || !batch->map || file_index < 0 || file_index >= batch->count) {
		return;
	}
	result = &batch->jobs[batch->map[file_index]].result;
	result->seen = 1;
	result->status = status;
	result->bytes_done = bytes_done;
	result->total_size = total_size;
	result->http_status = http_status;
	result->remote_mtime = (long)remote_mtime;
	free(result->source_url);
	result->source_url = strdup(source_url ? source_url : "");
	free(result->effective_url);
	result->effective_url = strdup(effective_url ? effective_url : "");
	free(result->error);
	result->error = (error && error[0]) ? strdup(error) : NULL;
}

static char *odm_server_url(const char *server, const char *filepath)
{
	char *url;
	size_t len;

	if(!filepath) {
		return strdup(server);
	}
	len = strlen(server) + strlen(filepath) + 2;
	if((url = malloc(len)) == NULL) {
		return NULL;
	}
	snprintf(url, len, "%s/%s", server, filepath);
	return url;
}

static int odm_payload_urls(struct dload_payload *payload, char ***urls_out,
		int *count_out)
{
	alpm_list_t *s;
	int n = 0, i = 0;
	char **urls;

	if(payload->fileurl) {
		if((urls = calloc(2, sizeof(*urls))) == NULL) {
			return -1;
		}
		if((urls[0] = strdup(payload->fileurl)) == NULL) {
			free(urls);
			return -1;
		}
		*urls_out = urls;
		*count_out = 1;
		return 0;
	}
	for(s = payload->cache_servers; s; s = s->next) {
		n++;
	}
	for(s = payload->servers; s; s = s->next) {
		n++;
	}
	if(n == 0) {
		*urls_out = NULL;
		*count_out = 0;
		return 0;
	}
	if((urls = calloc((size_t)n + 1, sizeof(*urls))) == NULL) {
		return -1;
	}
	for(s = payload->cache_servers; s; s = s->next) {
		if((urls[i++] = odm_server_url(s->data, payload->filepath)) == NULL) {
			goto err;
		}
	}
	for(s = payload->servers; s; s = s->next) {
		if((urls[i++] = odm_server_url(s->data, payload->filepath)) == NULL) {
			goto err;
		}
	}
	*urls_out = urls;
	*count_out = n;
	return 0;

err:
	while(i > 0) {
		free(urls[--i]);
	}
	free(urls);
	return -1;
}

static char *odm_file_url_path(const char *url)
{
	const char *path = url + strlen("file://");

	if(*path != '/') {
		/* drop an optional file://host/ authority */
		const char *slash = strchr(path, '/');
		if(!slash) {
			return NULL;
		}
		path = slash;
	}
	return decode_url_path(path);
}

static int odm_copy_local(const char *source, const char *dest, off_t max_size,
		struct stat *source_stat, char *error, size_t error_len)
{
	int in = -1, out = -1, ret = -1;
	char buffer[65536];

	if(stat(source, source_stat) != 0) {
		snprintf(error, error_len, "%s: %s", source, strerror(errno));
		return -1;
	}
	if(!S_ISREG(source_stat->st_mode)) {
		snprintf(error, error_len, "%s: not a regular file", source);
		return -1;
	}
	if(max_size > 0 && source_stat->st_size > max_size) {
		snprintf(error, error_len, "%s: size %jd exceeds maximum %jd",
				source, (intmax_t)source_stat->st_size, (intmax_t)max_size);
		return -1;
	}
	if((in = open(source, O_RDONLY)) == -1) {
		snprintf(error, error_len, "%s: %s", source, strerror(errno));
		return -1;
	}
	if((out = open(dest, O_WRONLY | O_CREAT | O_TRUNC, 0644)) == -1) {
		snprintf(error, error_len, "%s: %s", dest, strerror(errno));
		close(in);
		return -1;
	}
	while(true) {
		ssize_t got = read(in, buffer, sizeof(buffer));
		ssize_t written = 0;

		if(got < 0) {
			if(errno == EINTR) {
				continue;
			}
			snprintf(error, error_len, "%s: %s", source, strerror(errno));
			goto cleanup;
		}
		if(got == 0) {
			break;
		}
		while(written < got) {
			ssize_t n = write(out, buffer + written, (size_t)(got - written));
			if(n < 0) {
				if(errno == EINTR) {
					continue;
				}
				snprintf(error, error_len, "%s: %s", dest, strerror(errno));
				goto cleanup;
			}
			written += n;
		}
	}
	ret = 0;

cleanup:
	close(in);
	if(close(out) != 0 && ret == 0) {
		snprintf(error, error_len, "%s: %s", dest, strerror(errno));
		ret = -1;
	}
	return ret;
}

static void odm_copy_job(alpm_handle_t *handle, struct odm_job *job)
{
	struct dload_payload *payload = job->payload;
	const char *dest = payload->tempfile_name ? payload->tempfile_name
		: payload->destfile_name;
	int i;

	if(!dest) {
		odm_result_set_error(&job->result, "no output path");
		return;
	}
	if(job->url_count == 0) {
		odm_result_set_error(&job->result, "no server configured");
		return;
	}

	for(i = 0; i < job->url_count; i++) {
		struct stat st;
		char *source = odm_file_url_path(job->urls[i]);
		char error[512];

		if(!source) {
			snprintf(error, sizeof(error), "%s: invalid file URL", job->urls[i]);
		} else if(!payload->force && payload->mtime_existing_file &&
				stat(source, &st) == 0 &&
				st.st_mtime <= payload->mtime_existing_file) {
			free(source);
			job->result.status = ODM_STATUS_NOT_MODIFIED;
			job->result.seen = 1;
			job->result.remote_mtime = st.st_mtime;
			job->result.source_url = strdup(job->urls[i]);
			job->result.effective_url = strdup(job->urls[i]);
			return;
		} else if(odm_copy_local(source ? source : "", dest, payload->max_size,
				&st, error, sizeof(error)) == 0) {
			free(source);
			job->result.status = ODM_STATUS_DOWNLOADED;
			job->result.seen = 1;
			job->result.bytes_done = st.st_size;
			job->result.total_size = st.st_size;
			job->result.remote_mtime = st.st_mtime;
			job->result.source_url = strdup(job->urls[i]);
			job->result.effective_url = strdup(job->urls[i]);
			return;
		}
		free(source);
		if(i + 1 == job->url_count) {
			odm_result_set_error(&job->result, error);
		} else {
			_alpm_log(handle, ALPM_LOG_WARNING,
					_("failed retrieving file '%s' from %s : %s\n"),
					payload->remote_name ? payload->remote_name : "?",
					job->urls[i], error);
		}
	}
}

/* Database payloads carry an upper bound, not an exact expected size. */
static int odm_payload_exact_size(alpm_handle_t *handle,
		struct dload_payload *payload)
{
	const char *dbext = alpm_option_get_dbext(handle);
	size_t namelen, extlen;

	if(payload->signature || payload->max_size <= 0 || !payload->remote_name
			|| !dbext) {
		return 0;
	}
	namelen = strlen(payload->remote_name);
	extlen = strlen(dbext);
	if(namelen >= extlen &&
			strcmp(payload->remote_name + namelen - extlen, dbext) == 0) {
		return 0;
	}
	return 1;
}

static char *odm_output_path(const char *localpath, struct dload_payload *payload)
{
	if(!payload->tempfile_name) {
		return NULL;
	}
	return _alpm_get_fullpath(localpath, mbasename(payload->tempfile_name), "");
}

static void odm_set_mtime(const char *path, long seconds)
{
	if(path && seconds > 0) {
		struct timeval tv[2] = {
			{ .tv_sec = seconds, },
			{ .tv_sec = seconds, },
		};
		utimes(path, tv);
	}
}

/* Returns the ALPM_DOWNLOAD_COMPLETED result code for this job. */
static int odm_job_finalize(struct odm_job *job, const char *localpath)
{
	struct dload_payload *payload = job->payload;
	int ret = -1;

	if(!job->result.seen) {
		odm_result_set_error(&job->result, "download did not run");
	}

	if(job->result.status == ODM_STATUS_DOWNLOADED) {
		char *output = odm_output_path(localpath, payload);
		struct stat st;

		if(!output) {
			odm_result_set_error(&job->result, "no temporary file");
		} else if(stat(output, &st) != 0) {
			char error[512];
			snprintf(error, sizeof(error), "%s: %s", output, strerror(errno));
			odm_result_set_error(&job->result, error);
		} else if(payload->max_size > 0 && st.st_size > payload->max_size) {
			char error[512];
			snprintf(error, sizeof(error), "download exceeds maximum size %jd",
					(intmax_t)payload->max_size);
			odm_result_set_error(&job->result, error);
		} else if(strcmp(output, payload->tempfile_name) != 0 &&
				rename(output, payload->tempfile_name) != 0) {
			char error[512];
			snprintf(error, sizeof(error), "could not move %s to %s (%s)",
					output, payload->tempfile_name, strerror(errno));
			odm_result_set_error(&job->result, error);
		} else if(payload->destfile_name &&
				rename(payload->tempfile_name, payload->destfile_name) != 0) {
			char error[512];
			snprintf(error, sizeof(error), "could not rename %s to %s (%s)",
					payload->tempfile_name, payload->destfile_name,
					strerror(errno));
			odm_result_set_error(&job->result, error);
		} else {
			odm_set_mtime(payload->destfile_name ? payload->destfile_name
					: payload->tempfile_name, job->result.remote_mtime);
			ret = 0;
		}
		free(output);
	} else if(job->result.status == ODM_STATUS_NOT_MODIFIED) {
		if(payload->tempfile_name) {
			unlink(payload->tempfile_name);
		}
		ret = 1;
	}

	if(ret == -1 && payload->unlink_on_fail) {
		char *output = odm_output_path(localpath, payload);
		struct stat st;
		if(output && stat(output, &st) == 0 && st.st_size == 0) {
			unlink(output);
		}
		free(output);
	}
	return ret;
}

static void odm_job_completed(alpm_handle_t *handle, struct odm_job *job,
		int result, long long total)
{
	alpm_download_event_completed_t cb_data;

	if(!handle->dlcb || !job->payload->remote_name) {
		return;
	}
	cb_data.total = (off_t)total;
	cb_data.result = result;
	handle->dlcb(handle->dlcb_ctx, job->payload->remote_name,
			ALPM_DOWNLOAD_COMPLETED, &cb_data);
}

/* Returns -1 on error, 0 if at least one file was downloaded, 1 otherwise. */
static int odm_run_batch(alpm_handle_t *handle, struct odm_job *jobs, int count,
		const char *localpath)
{
	struct odm_batch batch;
	odm_pacman_file *files = NULL;
	int *map = NULL, *results = NULL;
	int http_count = 0, i, ret = 1, required_error = 0;

	if(count == 0) {
		return 1;
	}
	batch.dl.handle = handle;
	batch.jobs = jobs;
	batch.count = count;
	batch.map = NULL;

	for(i = 0; i < count; i++) {
		struct dload_payload *payload = jobs[i].payload;

		if(jobs[i].url_count <= 0) {
			odm_result_set_error(&jobs[i].result, "no server configured");
		} else if(payload_is_file_url(jobs[i].urls[0])) {
			odm_copy_job(handle, &jobs[i]);
		} else if(payload_http_url(jobs[i].urls[0])) {
			http_count++;
		} else {
			char error[512];
			snprintf(error, sizeof(error), "unsupported URL scheme: %s",
					jobs[i].urls[0]);
			odm_result_set_error(&jobs[i].result, error);
		}
	}

	if(http_count > 0) {
		int n = 0, odmret;

		files = calloc(http_count, sizeof(*files));
		map = calloc(http_count, sizeof(*map));
		results = calloc(http_count, sizeof(*results));
		if(!files || !map || !results) {
			handle->pm_errno = ALPM_ERR_MEMORY;
			for(i = 0; i < count; i++) {
				if(!jobs[i].result.seen) {
					odm_result_set_error(&jobs[i].result, "out of memory");
				}
			}
			goto cleanup;
		}

		for(i = 0; i < count; i++) {
			struct odm_job *job = &jobs[i];
			struct dload_payload *payload = job->payload;

			if(job->url_count <= 0 || !payload_http_url(job->urls[0])) {
				continue;
			}
			map[n] = i;
			files[n].url = job->urls[0];
			files[n].filename = payload->tempfile_name
					? mbasename(payload->tempfile_name) : payload->remote_name;
			files[n].mirrors = (const char *const *)(job->urls + 1);
			files[n].mirror_count = job->url_count - 1;
			/* packages know their exact size; dbs and signatures only
			 * have a hard upper bound */
			if(odm_payload_exact_size(handle, payload)) {
				files[n].expected_size = payload->max_size;
			} else {
				files[n].max_size = payload->max_size;
			}
			files[n].if_modified_since = (!payload->force
					&& payload->mtime_existing_file)
					? (long long)payload->mtime_existing_file : 0;
			files[n].allow_resume = payload->allow_resume
					&& files[n].if_modified_since == 0;
			files[n].optional = payload->errors_ok;
			n++;
		}

		batch.map = map;
		odmret = odm_pacman_download(files, http_count, localpath,
				(int)handle->odm_connections,
				(long long)handle->odm_chunk_size * 1024 * 1024,
				(int)handle->odm_parallel_packages,
				getenv("HTTP_USER_AGENT"),
				odm_dl_progress_cb, odm_dl_log_cb, odm_dl_complete_cb, NULL,
				handle->disable_dl_timeout, &batch, results);
		if(odmret < 0) {
			required_error = 1;
		}
		for(i = 0; i < http_count; i++) {
			struct odm_job *job = &jobs[map[i]];
			if(!job->result.seen) {
				/* the completion callback should always fire; results[] is
				 * only a fallback */
				job->result.seen = 1;
				job->result.status = results[i];
				if(results[i] == ODM_STATUS_FAILED) {
					odm_result_set_error(&job->result, "download failed");
				}
			}
		}
	}

cleanup:
	for(i = 0; i < count; i++) {
		struct odm_job *job = &jobs[i];
		struct dload_payload *payload = job->payload;
		long long total = 0;
		int result = odm_job_finalize(job, localpath);

		if(result == 0) {
			ret = 0;
			total = job->result.bytes_done > 0 ? job->result.bytes_done
				: job->result.total_size;
		} else if(result == -1) {
			if(!payload->errors_ok) {
				_alpm_log(handle, ALPM_LOG_ERROR,
						_("failed retrieving file '%s' from %s : %s\n"),
						payload->remote_name ? payload->remote_name : "?",
						job->urls && job->url_count > 0
							? job->urls[job->url_count - 1] : "?",
						job->result.error ? job->result.error : "download failed");
				required_error = 1;
			}
		}
		/* jobs that never started still need a bar before COMPLETE */
		odm_job_init_event(handle, job);
		odm_job_completed(handle, job, result, total);
	}

	free(files);
	free(map);
	free(results);
	return required_error ? -1 : ret;
}

static char *odm_url_strip_query(const char *url)
{
	char *copy = strdup(url);
	char *cut;

	if(!copy) {
		return NULL;
	}
	if((cut = strchr(copy, '?'))) {
		*cut = '\0';
	}
	if((cut = strchr(copy, '#'))) {
		*cut = '\0';
	}
	return copy;
}

/* Builds the *.sig job for a payload that was accepted. Returns 1 if a job was
 * created, 0 if no signature is wanted, -1 on allocation failure. */
static int odm_build_signature_job(alpm_handle_t *handle, struct odm_job *main_job,
		struct odm_job *sig_job)
{
	struct dload_payload *payload = main_job->payload;
	struct dload_payload *sig = NULL;
	const char *realname, *dbext = alpm_option_get_dbext(handle);
	char *base = NULL, **urls = NULL;
	int start = 0, count, i;

	if(!payload->download_signature || payload->signature) {
		return 0;
	}
	if(main_job->result.status != ODM_STATUS_DOWNLOADED &&
			main_job->result.status != ODM_STATUS_NOT_MODIFIED) {
		return 0;
	}
	realname = payload->destfile_name ? payload->destfile_name
		: payload->tempfile_name;
	if(!realname) {
		return 0;
	}

	/* Prefer the effective URL when it names the archive or database, as the
	 * cURL backend does. */
	if(main_job->result.effective_url && main_job->result.effective_url[0]) {
		char *effective = odm_url_strip_query(main_job->result.effective_url);
		const char *filename = effective ? get_filename(effective) : NULL;
		if(filename && ((dbext && strstr(filename, dbext))
				|| strstr(filename, ".pkg"))) {
			base = effective;
		} else {
			free(effective);
		}
	}
	if(!base && main_job->result.source_url) {
		for(i = 0; i < main_job->url_count; i++) {
			if(strcmp(main_job->urls[i], main_job->result.source_url) == 0) {
				start = i;
				break;
			}
		}
		base = odm_url_strip_query(main_job->urls[start]);
	}
	if(!base) {
		return 0;
	}

	/* The signature lives beside the payload we accepted; later mirrors stay
	 * as ordered fallbacks. Optional signatures (e.g. unsigned Arch repos)
	 * usually exist on no mirror at all, so probing every one of them stalls
	 * the sync for minutes. Ask only the mirror that served the payload. */
	count = payload->signature_optional ? 1 : main_job->url_count - start;
	urls = calloc((size_t)count + 1, sizeof(*urls));
	if(!urls) {
		free(base);
		return -1;
	}
	for(i = 0; i < count; i++) {
		const char *url = i == 0 ? base : main_job->urls[start + i];
		size_t len = strlen(url) + 5;
		if((urls[i] = malloc(len)) == NULL) {
			goto err;
		}
		snprintf(urls[i], len, "%s.sig", url);
	}

	if((sig = calloc(1, sizeof(*sig))) == NULL) {
		goto err;
	}
	if(payload->remote_name) {
		size_t len = strlen(payload->remote_name) + 5;
		if((sig->remote_name = malloc(len)) == NULL) {
			goto err;
		}
		snprintf(sig->remote_name, len, "%s.sig", payload->remote_name);
	}
	sig->destfile_name = _alpm_get_fullpath("", realname, ".sig");
	sig->tempfile_name = _alpm_get_fullpath("", realname, ".sig.part");
	if(!sig->destfile_name || !sig->tempfile_name) {
		goto err;
	}
	sig->signature = 1;
	sig->handle = handle;
	sig->force = payload->force;
	sig->unlink_on_fail = payload->unlink_on_fail;
	sig->errors_ok = payload->signature_optional;
	/* same hard upper limit as the cURL backend */
	sig->max_size = 16 * 1024;

	free(base);
	sig_job->payload = sig;
	sig_job->owns_payload = 1;
	sig_job->urls = urls;
	sig_job->url_count = count;
	return 1;

err:
	free(base);
	if(sig) {
		_alpm_dload_payload_reset(sig);
		free(sig);
	}
	while(count > 0) {
		free(urls[--count]);
	}
	free(urls);
	return -1;
}

/* Returns -1 on error, 0 if at least one file was downloaded, 1 otherwise. */
static int odm_download_payloads(alpm_handle_t *handle, alpm_list_t *payloads,
		const char *localpath)
{
	int count = alpm_list_count(payloads);
	struct odm_job *jobs = NULL, *sigs = NULL;
	alpm_list_t *p;
	int i, ret, sig_count = 0;

	if(count == 0) {
		return 1;
	}
	if((jobs = calloc(count, sizeof(*jobs))) == NULL) {
		RET_ERR(handle, ALPM_ERR_MEMORY, -1);
	}
	for(p = payloads, i = 0; p; p = p->next, i++) {
		struct dload_payload *payload = p->data;
		jobs[i].payload = payload;
		if(odm_payload_urls(payload, &jobs[i].urls, &jobs[i].url_count) != 0) {
			handle->pm_errno = ALPM_ERR_MEMORY;
			odm_result_set_error(&jobs[i].result, "out of memory");
		}
	}

	ret = odm_run_batch(handle, jobs, count, localpath);

	for(i = 0; i < count; i++) {
		struct odm_job *job = &jobs[i];
		if(job->payload->download_signature && !job->payload->signature
				&& (job->result.status == ODM_STATUS_DOWNLOADED
					|| job->result.status == ODM_STATUS_NOT_MODIFIED)) {
			sig_count++;
		}
	}
	if(sig_count > 0) {
		int n = 0, sret;

		if((sigs = calloc(sig_count, sizeof(*sigs))) == NULL) {
			RET_ERR(handle, ALPM_ERR_MEMORY, -1);
		}
		for(i = 0; i < count; i++) {
			struct odm_job *job = &jobs[i];
			int built;

			if(!job->payload->download_signature || job->payload->signature
					|| (job->result.status != ODM_STATUS_DOWNLOADED
						&& job->result.status != ODM_STATUS_NOT_MODIFIED)) {
				continue;
			}
			built = odm_build_signature_job(handle, job, &sigs[n]);
			if(built < 0) {
				_alpm_log(handle, ALPM_LOG_ERROR,
						_("could not prepare signature download for %s\n"),
						job->payload->remote_name ? job->payload->remote_name : "?");
				if(!job->payload->signature_optional) {
					ret = -1;
				}
			} else if(built > 0) {
				n++;
			}
		}
		sret = odm_run_batch(handle, sigs, n, localpath);
		if(sret < 0) {
			ret = -1;
		} else if(sret == 0 && ret == 1) {
			ret = 0;
		}
		for(i = 0; i < n; i++) {
			odm_job_clear(&sigs[i], 1);
		}
		free(sigs);
	}

	for(i = 0; i < count; i++) {
		odm_job_clear(&jobs[i], 0);
	}
	free(jobs);
	return ret;
}

static void mark_odm_payloads(alpm_handle_t *handle, alpm_list_t *payloads)
{
	alpm_list_t *p;

	if(!handle->odm_enabled || handle->fetchcb) {
		return;
	}
	for(p = payloads; p; p = p->next) {
		struct dload_payload *payload = p->data;
		const char *url = payload->fileurl;

		if(!url) {
			if(payload->cache_servers) {
				url = payload->cache_servers->data;
			} else if(payload->servers) {
				url = payload->servers->data;
			}
		}
		if(!url) {
			continue;
		}
		if(payload_http_url(url)) {
			payload->use_odm = 1;
		} else if(payload_is_file_url(url)) {
			payload->use_local = 1;
		}
	}
}

/* Returns -1 on error, 0 if a file was downloaded, 1 if nothing was. */
static int download_payloads(alpm_handle_t *handle, alpm_list_t *payloads,
		const char *localpath)
{
#ifdef HAVE_LIBCURL
	alpm_list_t *native = NULL, *curlp = NULL, *p;
	int odmret, curlret, ret;

	for(p = payloads; p; p = p->next) {
		struct dload_payload *payload = p->data;
		if(payload->use_odm || payload->use_local) {
			native = alpm_list_add(native, payload);
		} else {
			curlp = alpm_list_add(curlp, payload);
		}
	}
	odmret = odm_download_payloads(handle, native, localpath);
	curlret = curl_download_internal(handle, curlp);
	alpm_list_free(native);
	alpm_list_free(curlp);

	if(odmret == -1 || curlret == -1) {
		ret = -1;
	} else if(odmret == 0 || curlret == 0) {
		ret = 0;
	} else {
		ret = 1;
	}
	return ret;
#else
	return odm_download_payloads(handle, payloads, localpath);
#endif
}

#endif /* HAVE_ODM */

static int payload_download_fetchcb(struct dload_payload *payload,
		const char *server, const char *localpath)
{
	int ret;
	char *fileurl;
	alpm_handle_t *handle = payload->handle;

	size_t len = strlen(server) + strlen(payload->filepath) + 2;
	MALLOC(fileurl, len, RET_ERR(handle, ALPM_ERR_MEMORY, -1));
	snprintf(fileurl, len, "%s/%s", server, payload->filepath);

	ret = handle->fetchcb(handle->fetchcb_ctx, fileurl, localpath, payload->force);
	free(fileurl);

	return ret;
}

static int move_file(const char *filepath, const char *directory)
{
	ASSERT(filepath != NULL, return -1);
	ASSERT(directory != NULL, return -1);
	int ret = finalize_download_file(filepath);
	if(ret != 0) {
		return ret;
	}
	const char *filename = mbasename(filepath);
	char *dest = _alpm_get_fullpath(directory, filename, "");
	if(rename(filepath, dest)) {
		FREE(dest);
		return -1;
	}
	FREE(dest);
	return 0;
}

static int finalize_download_locations(alpm_list_t *payloads, const char *localpath)
{
	ASSERT(payloads != NULL, return -1);
	ASSERT(localpath != NULL, return -1);
	alpm_list_t *p;
	struct stat st;
	int returnvalue = 0;
	for(p = payloads; p; p = p->next) {
		struct dload_payload *payload = p->data;
		const char *filename = NULL;

		if(payload->destfile_name && stat(payload->destfile_name, &st) == 0) {
			filename = payload->destfile_name;
		} else if(stat(payload->tempfile_name, &st) == 0) {
			filename = payload->tempfile_name;
		}

		if(filename) {
			int ret = move_file(filename, localpath);

			if(ret == -1) {
				if(payload->mtime_existing_file == 0) {
					_alpm_log(payload->handle, ALPM_LOG_ERROR, _("could not move %s into %s (%s)\n"),
							filename, localpath, strerror(errno));
					returnvalue = -1;
				}
			}
		}

		if (payload->download_signature) {
			char *sig_filename;
			int ret;

			filename = payload->destfile_name ? payload->destfile_name : payload->tempfile_name;
			sig_filename = _alpm_get_fullpath("", filename, ".sig");
			ASSERT(sig_filename, RET_ERR(payload->handle, ALPM_ERR_MEMORY, -1));
			ret = move_file(sig_filename, localpath);
			free(sig_filename);

			if(ret == -1) {
				sig_filename = _alpm_get_fullpath("", filename, ".sig.part");
				ASSERT(sig_filename, RET_ERR(payload->handle, ALPM_ERR_MEMORY, -1));
				move_file(sig_filename, localpath);
				free(sig_filename);
			}
		}

		if(payload->use_odm && payload->destfile_name) {
			/* ODM resume control file travels with the downloaded package */
			char *odm_filename = _alpm_get_fullpath("", payload->destfile_name, ".part.odm");
			ASSERT(odm_filename, RET_ERR(payload->handle, ALPM_ERR_MEMORY, -1));
			if(stat(odm_filename, &st) == 0)
				move_file(odm_filename, localpath);
			free(odm_filename);
		}
	}
	return returnvalue;
}

static void prepare_resumable_downloads(alpm_handle_t *handle, alpm_list_t *payloads,
		const char *localpath)
{
	struct passwd const *pw = NULL;
	ASSERT(handle != NULL, return);
	ASSERT(payloads != NULL, return);
	ASSERT(localpath != NULL, return);
	if(_alpm_use_sandbox(handle)) {
		ASSERT((pw = getpwnam(handle->sandboxuser)) != NULL, return);
	}
	alpm_list_t *p;
	for(p = payloads; p; p = p->next) {
		struct dload_payload *payload = p->data;
		if(payload->destfile_name) {
			const char *destfilename = mbasename(payload->destfile_name);
			char *dest = _alpm_get_fullpath(localpath, destfilename, "");
			struct stat deststat;
			if(stat(dest, &deststat) == 0 && deststat.st_size != 0) {
				payload->mtime_existing_file = deststat.st_mtime;
			}
			FREE(dest);
		}
		if(payload->use_odm && _alpm_use_sandbox(handle) && payload->destfile_name) {
			char *odm_src = _alpm_get_fullpath(localpath, payload->remote_name, ".part.odm");
			char *odm_dst = _alpm_get_fullpath("", payload->destfile_name, ".part.odm");
			struct stat st;
			if(odm_src && odm_dst && stat(odm_src, &st) == 0 &&
					rename(odm_src, odm_dst) == 0 && pw) {
				chown(odm_dst, pw->pw_uid, pw->pw_gid);
			}
			FREE(odm_src);
			FREE(odm_dst);
		}
		if(!payload->tempfile_name || !_alpm_use_sandbox(handle)) {
			continue;
		}
		const char *filename = mbasename(payload->tempfile_name);
		char *src = _alpm_get_fullpath(localpath, filename, "");
		struct stat st;
		if(stat(src, &st) != 0 || st.st_size == 0) {
			FREE(src);
			continue;
		}
		if(rename(src, payload->tempfile_name) != 0) {
			FREE(src);
			continue;
		}
		if(pw != NULL) {
			ASSERT(chown(payload->tempfile_name, pw->pw_uid, pw->pw_gid), return);
		}
		FREE(src);
	}
}

/* Returns -1 if an error happened for a required file
 * Returns 0 if a payload was actually downloaded
 * Returns 1 if no files were downloaded and all errors were non-fatal
 */
int _alpm_download(alpm_handle_t *handle,
		alpm_list_t *payloads /* struct dload_payload */,
		const char *localpath,
		const char *temporary_localpath)
{
	int ret;
	int finalize_ret = 0;
	int childsig = 0;
#ifdef HAVE_ODM
	mark_odm_payloads(handle, payloads);
#endif
	prepare_resumable_downloads(handle, payloads, localpath);

	if(handle->fetchcb == NULL) {
#if defined(HAVE_LIBCURL) || defined(HAVE_ODM)
		if(_alpm_use_sandbox(handle)) {
			ret = download_internal_sandboxed(handle, payloads, temporary_localpath, &childsig);
		} else {
#ifdef HAVE_ODM
			ret = download_payloads(handle, payloads, temporary_localpath);
#else
			ret = curl_download_internal(handle, payloads);
#endif
		}
#else
		RET_ERR(handle, ALPM_ERR_EXTERNAL_DOWNLOAD, -1);
#endif
	} else {
		alpm_list_t *p;
		int updated = 0;
		for(p = payloads; p; p = p->next) {
			struct dload_payload *payload = p->data;
			alpm_list_t *s;
			ret = -1;

			if(payload->fileurl) {
				ret = handle->fetchcb(handle->fetchcb_ctx, payload->fileurl, temporary_localpath, payload->force);
				if (ret != -1 && payload->download_signature) {
					/* Download signature if requested */
					char *sig_fileurl;
					size_t sig_len = strlen(payload->fileurl) + 5;
					int retsig = -1;

					MALLOC(sig_fileurl, sig_len, RET_ERR(handle, ALPM_ERR_MEMORY, -1));
					snprintf(sig_fileurl, sig_len, "%s.sig", payload->fileurl);

					retsig = handle->fetchcb(handle->fetchcb_ctx, sig_fileurl, temporary_localpath,  payload->force);
					free(sig_fileurl);

					if(!payload->signature_optional) {
						ret = retsig;
					}
				}
			} else {
				for(s = payload->cache_servers; s; s = s->next) {
					ret = payload_download_fetchcb(payload, s->data, temporary_localpath);
					if (ret != -1) {
						goto download_signature;
					}
				}
				for(s = payload->servers; s; s = s->next) {
					ret = payload_download_fetchcb(payload, s->data, temporary_localpath);
					if (ret != -1) {
						goto download_signature;
					}
				}

download_signature:
				if (ret != -1 && payload->download_signature) {
					/* Download signature if requested */
					char *sig_fileurl;
					size_t sig_len = strlen(s->data) + strlen(payload->filepath) + 6;
					int retsig = -1;

					MALLOC(sig_fileurl, sig_len, RET_ERR(handle, ALPM_ERR_MEMORY, -1));
					snprintf(sig_fileurl, sig_len, "%s/%s.sig", (const char *)(s->data), payload->filepath);

					retsig = handle->fetchcb(handle->fetchcb_ctx, sig_fileurl, temporary_localpath, payload->force);
					free(sig_fileurl);

					if(!payload->signature_optional) {
						ret = retsig;
					}
				}
			}

			if(ret == -1 && !payload->errors_ok) {
				RET_ERR(handle, ALPM_ERR_EXTERNAL_DOWNLOAD, -1);
			} else if(ret == 0) {
				updated = 1;
			}
		}
		ret = updated ? 0 : 1;
	}

	if(_alpm_use_sandbox(handle)) {
		finalize_ret = finalize_download_locations(payloads, localpath);
		_alpm_remove_temporary_download_dir(temporary_localpath);
	}

	/* propagate after finalizing so .part files get copied over */
	if(childsig != 0) {
		kill(getpid(), childsig);
	}
	if(finalize_ret != 0 && ret == 0) {
		RET_ERR(handle, ALPM_ERR_RETRIEVE, -1);
	}

	return ret;
}

static const char *url_basename(const char *url)
{
	const char *filebase = strrchr(url, '/');

	if(filebase == NULL) {
		return NULL;
	}

	filebase++;
	if(*filebase == '\0') {
		return NULL;
	}

	return filebase;
}

int SYMEXPORT alpm_fetch_pkgurl(alpm_handle_t *handle, const alpm_list_t *urls,
	  alpm_list_t **fetched)
{
	alpm_siglevel_t siglevel = alpm_option_get_remote_file_siglevel(handle);
	const char *cachedir;
	char *temporary_cachedir = NULL;
	alpm_list_t *payloads = NULL;
	const alpm_list_t *i;
	alpm_event_t event;

	CHECK_HANDLE(handle, return -1);
	ASSERT(*fetched == NULL, RET_ERR(handle, ALPM_ERR_WRONG_ARGS, -1));

	/* find a valid cache dir to download to */
	cachedir = _alpm_filecache_setup(handle);
	temporary_cachedir = _alpm_download_dir_setup(handle, cachedir);
	ASSERT(temporary_cachedir != NULL, return -1);

	for(i = urls; i; i = i->next) {
		char *url = i->data;
		char *filepath = NULL;
		const char *urlbase = url_basename(url);

		if(urlbase) {
			/* attempt to find the file in our pkgcache */
			filepath = _alpm_filecache_find(handle, urlbase);

			if(filepath && (siglevel & ALPM_SIG_PACKAGE)) {
				char *sig_filename = _alpm_get_fullpath("", urlbase, ".sig");

				/* if there's no .sig file then forget about the pkg file and go for download */
				if(!_alpm_filecache_exists(handle, sig_filename)) {
					free(filepath);
					filepath = NULL;
				}

				free(sig_filename);
			}
		}

		if(filepath) {
			/* the file is locally cached so add it to the output right away */
			alpm_list_append(fetched, filepath);
		} else {
			struct dload_payload *payload = NULL;
			char *c;

			ASSERT(url, GOTO_ERR(handle, ALPM_ERR_WRONG_ARGS, err));
			CALLOC(payload, 1, sizeof(*payload), GOTO_ERR(handle, ALPM_ERR_MEMORY, err));
			STRDUP(payload->fileurl, url, FREE(payload); GOTO_ERR(handle, ALPM_ERR_MEMORY, err));

			STRDUP(payload->remote_name, get_filename(payload->fileurl),
				GOTO_ERR(handle, ALPM_ERR_MEMORY, err));

			c = strrchr(url, '/');
			if(c != NULL &&  strstr(c, ".pkg") && payload->remote_name && strlen(payload->remote_name) > 0) {
				/* we probably have a usable package filename to download to */
				payload->destfile_name = _alpm_get_fullpath(temporary_cachedir, payload->remote_name, "");
				payload->tempfile_name = _alpm_get_fullpath(temporary_cachedir, payload->remote_name, ".part");
				payload->allow_resume = 1;

				if(!payload->destfile_name || !payload->tempfile_name) {
					goto err;
				}

			} else {
				/* The URL does not contain a filename, so download to a temporary location.
				 * We can not support resuming this kind of download; any partial transfers
				 * will be destroyed */
				payload->unlink_on_fail = 1;

				payload->tempfile_openmode = "wb";
				payload->localf = create_tempfile(payload, temporary_cachedir);
				if(payload->localf == NULL) {
					goto err;
				}
			}

			payload->handle = handle;
			payload->download_signature = (siglevel & ALPM_SIG_PACKAGE);
			payload->signature_optional = (siglevel & ALPM_SIG_PACKAGE_OPTIONAL);
			payloads = alpm_list_add(payloads, payload);
		}
	}

	if(payloads) {
		event.type = ALPM_EVENT_PKG_RETRIEVE_START;
		event.pkg_retrieve.num = alpm_list_count(payloads);
		event.pkg_retrieve.total_size = 0;
		EVENT(handle, &event);
		if(_alpm_download(handle, payloads, cachedir, temporary_cachedir) == -1) {
			_alpm_log(handle, ALPM_LOG_WARNING, _("failed to retrieve some files\n"));
			event.type = ALPM_EVENT_PKG_RETRIEVE_FAILED;
			EVENT(handle, &event);
			GOTO_ERR(handle, ALPM_ERR_RETRIEVE, err);
		} else {
			event.type = ALPM_EVENT_PKG_RETRIEVE_DONE;
			EVENT(handle, &event);
		}

		for(i = payloads; i; i = i->next) {
			struct dload_payload *payload = i->data;
			char *filepath;

			if(payload->destfile_name) {
				const char *filename = mbasename(payload->destfile_name);
				filepath = _alpm_filecache_find(handle, filename);
			} else {
				const char *filename = mbasename(payload->tempfile_name);
				filepath = _alpm_filecache_find(handle, filename);
			}
			if(filepath) {
				alpm_list_append(fetched, filepath);
			} else {
				_alpm_log(handle, ALPM_LOG_WARNING, _("download completed successfully but no file in the cache\n"));
				GOTO_ERR(handle, ALPM_ERR_RETRIEVE, err);
			}
		}

		alpm_list_free_inner(payloads, (alpm_list_fn_free)_alpm_dload_payload_reset);
		FREELIST(payloads);
	}

	FREE(temporary_cachedir);
	return 0;

err:
	alpm_list_free_inner(payloads, (alpm_list_fn_free)_alpm_dload_payload_reset);
	FREE(temporary_cachedir);
	FREELIST(payloads);
	FREELIST(*fetched);

	return -1;
}

void _alpm_dload_payload_reset(struct dload_payload *payload)
{
	ASSERT(payload, return);

	if(payload->localf != NULL) {
		fclose(payload->localf);
		payload->localf = NULL;
	}

	FREE(payload->remote_name);
	FREE(payload->tempfile_name);
	FREE(payload->destfile_name);
	FREE(payload->fileurl);
	FREE(payload->filepath);
	*payload = (struct dload_payload){0};
}
