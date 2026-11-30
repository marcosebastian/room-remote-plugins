"""YouTube Data API browsing for the Room Remote video widget."""

from concurrent.futures import ThreadPoolExecutor
from html import unescape
from http.client import HTTPException
import json
import re
import stat
from threading import Lock
from time import monotonic
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener

from .plugin_alerts import PluginAuthorizationRejected
from .provider_plugins import PluginField, ProviderPlugin
from .vendor_oauth import _NoRedirects, _text as _oauth_text, public_callback_url


VIDEO_ID = re.compile(r"[A-Za-z0-9_-]{11}")
_CHANNEL_ID = re.compile(r"UC[A-Za-z0-9_-]{22}")
_PLAYLIST_ID = re.compile(r"[A-Za-z0-9_-]{1,80}")
_DATA_API = "https://www.googleapis.com/youtube/v3/"
_RESULTS = 12
_VIDEO_LIMIT = 50
_VIDEO_PARTS = "id,snippet,status"
_VIDEO_FIELDS = "items(id,snippet(title,channelTitle,publishedAt,thumbnails),status(embeddable,madeForKids,privacyStatus))"
_LIBRARY_TTL = 300
_OAUTH_EXPORT_LIMIT = 32768
_OAUTH_EXPORT_NAME = "youtube-oauth.json"


class YouTubeUnavailable(RuntimeError):
    """A user-facing error with no raw upstream response or credentials."""


class YouTubePlaylistUnavailable(YouTubeUnavailable):
    pass


def select_youtube_callback(environment, shared_callback, tunnel_callback, *, managed=False):
    override = environment.get("OGAR_YOUTUBE_OAUTH_CALLBACK_URL", "").strip()
    if not override:
        return shared_callback or tunnel_callback
    callback = public_callback_url(override)
    if managed and callback != shared_callback:
        raise ValueError("A managed home must use its exact HTTPS OAuth callback.")
    return callback


def load_youtube_oauth(data, environment, callback=None, *, managed=False):
    """Read this server's Google web application credentials without exposing export contents."""
    client_id = environment.get("OGAR_YOUTUBE_OAUTH_CLIENT_ID", "").strip()
    client_secret = environment.get("OGAR_YOUTUBE_OAUTH_CLIENT_SECRET", "").strip()
    if client_id or client_secret:
        if not callback:
            raise ValueError("Set the public HTTPS OAuth callback alongside the YouTube environment credentials.")
        return _oauth_configuration(client_id, client_secret, public_callback_url(callback))

    path = data / _OAUTH_EXPORT_NAME
    try:
        details = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise ValueError("Couldn’t read youtube-oauth.json.") from None
    if not stat.S_ISREG(details.st_mode) or details.st_mode & 0o077 or details.st_size > _OAUTH_EXPORT_LIMIT:
        raise ValueError("Use a private regular youtube-oauth.json file no larger than 32 KiB.")
    try:
        with path.open("rb") as source:
            raw = source.read(_OAUTH_EXPORT_LIMIT + 1)
        export = json.loads(raw) if len(raw) <= _OAUTH_EXPORT_LIMIT else None
    except (OSError, ValueError, RecursionError):
        raise ValueError("Couldn’t read the Google OAuth web client export in youtube-oauth.json.") from None
    web = _mapping(_mapping(export).get("web"))
    redirects = web.get("redirect_uris")
    if not isinstance(redirects, list):
        raise ValueError("Download a Google OAuth Web application client export with a registered callback.")
    supported = set()
    for candidate in redirects:
        try:
            supported.add(public_callback_url(candidate))
        except ValueError:
            continue
    if callback in supported:
        redirect = callback
    elif managed:
        raise ValueError("Register this managed home’s HTTPS callback in the Google OAuth web client.")
    elif len(supported) == 1:
        redirect = next(iter(supported))
    else:
        raise ValueError("Register one Room Remote HTTPS callback or set the server’s exact public callback.")
    return _oauth_configuration(web.get("client_id"), web.get("client_secret"), redirect)


def _oauth_configuration(client_id, secret, redirect):
    client_id = _oauth_text(client_id, 256)
    secret = _oauth_text(secret, 4096)
    if not client_id or ":" in client_id or not secret:
        raise ValueError("Configure the Google OAuth web client ID and secret together.")
    return {"clientID": client_id, "clientSecret": secret, "redirectURI": redirect}


def library_status(connected):
    return {"connected": connected, "browseAvailable": connected, "channelTitle": None, "videos": [],
            "featuredVideo": None, "featuredSource": None}


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _matching(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _title(value):
    return unescape(value).strip()[:250] if isinstance(value, str) else ""


def _thumbnail(snippet):
    thumbnails = _mapping(snippet.get("thumbnails"))
    for size in ("high", "medium", "default"):
        value = _mapping(thumbnails.get(size)).get("url")
        if not isinstance(value, str) or len(value) > 512:
            continue
        try:
            parsed = urlsplit(value)
        except ValueError:
            continue
        if parsed.scheme == "https" and parsed.netloc == "i.ytimg.com" and parsed.path.startswith("/vi/"):
            return value
    return None


def _video_data(rows, *, allow_unlisted=False):
    allowed_statuses = {"public", "unlisted"} if allow_unlisted else {"public"}
    videos = {}
    for row in rows:
        identifier = row.get("id")
        status = _mapping(row.get("status"))
        snippet = _mapping(row.get("snippet"))
        title = _title(snippet.get("title"))
        if (not _matching(VIDEO_ID, identifier) or not title or status.get("embeddable") is not True
                or type(status.get("madeForKids")) is not bool or status.get("privacyStatus") not in allowed_statuses):
            continue
        published = snippet.get("publishedAt")
        videos[identifier] = (published if isinstance(published, str) else "", {
            "id": identifier, "title": title, "channelTitle": _title(snippet.get("channelTitle")),
            "thumbnailURL": _thumbnail(snippet), "madeForKids": status["madeForKids"],
        })
    return videos


def revoke_youtube(record):
    """Revoke the Google OAuth grant before discarding a saved connection."""
    token = record.get("refreshToken") or record.get("accessToken")
    if not token:
        return
    request = Request("https://oauth2.googleapis.com/revoke", data=urlencode({"token": token}).encode("ascii"),
                      headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    try:
        with build_opener(_NoRedirects()).open(request, timeout=6):
            return
    except HTTPError as error:
        with error:
            # Google returns 400 for a token that is already invalid or revoked.
            if error.code == 400:
                return
    except (OSError, HTTPException):
        pass
    raise YouTubeUnavailable("Google couldn’t revoke YouTube access. Try disconnecting again.")


class YouTubeProvider:
    def __init__(self, access=None, expire=None, connection_id=None):
        self.access = access
        self.expire = expire
        self.connection_id = connection_id
        self._library = None
        self._library_lock = Lock()

    def initial_devices(self):
        return [{
            "id": "youtube:player", "name": "YouTube", "kind": "media-player", "brand": "YouTube",
            "isReachable": True, "capabilities": {
                "power": False, "brightness": False, "color": False, "temperature": None,
            },
        }]

    def discover(self):
        # Refresh an expired authorization even when the widget has no active viewers.
        if self.access is not None:
            try:
                self.authorization()
            except RuntimeError:
                pass
        return self.initial_devices()

    def authorization(self):
        access = self.access
        if access is not None:
            try:
                return access()
            except PluginAuthorizationRejected:
                self.invalidate(access)
                raise
        return None

    def invalidate(self, access):
        if self.expire is not None:
            self.expire()
        if self.access is access:
            self.access = None
            self._library = None

    def validate_cloud(self):
        self.channel_title()
        return 1

    def channel_title(self):
        channels = self.request("channels", part="snippet", mine="true", fields="items(snippet/title)")
        title = _title(_mapping(channels[0].get("snippet")).get("title")) if channels else ""
        if not title:
            raise YouTubeUnavailable("This Google account needs a YouTube channel. Open YouTube to finish setting it up.")
        return title

    def browse(self, *, query=None, video_id=None):
        connected = self.access is not None
        result = library_status(connected)
        if not connected:
            return result
        if video_id:
            result["videos"] = self.videos([video_id], allow_unlisted=True)
        elif query:
            items = self.request("search", part="snippet", type="video", q=query, videoEmbeddable="true",
                                 maxResults=_RESULTS, fields="items(id/videoId)")
            result["videos"] = self.videos(_mapping(item.get("id")).get("videoId") for item in items)
        else:
            result.update(self.library())
        return result

    def library(self):
        with self._library_lock:
            if self._library is not None and self._library[0] > monotonic():
                return self._library[1]
            title = self.channel_title()
            subscriptions = self.request("subscriptions", part="snippet", mine="true", order="relevance",
                                         maxResults=_RESULTS, fields="items(snippet/resourceId/channelId)")
            ids = [_mapping(_mapping(item.get("snippet")).get("resourceId")).get("channelId") for item in subscriptions]
            channels = ",".join(dict.fromkeys(item for item in ids if _matching(_CHANNEL_ID, item)))
            videos = []
            if channels:
                rows = self.request("channels", part="contentDetails", id=channels,
                                    fields="items(contentDetails/relatedPlaylists/uploads)")
                uploads = [_mapping(_mapping(item.get("contentDetails")).get("relatedPlaylists")).get("uploads")
                           for item in rows]
                playlists = [item for item in dict.fromkeys(uploads) if _matching(_PLAYLIST_ID, item)]
                if playlists:
                    with ThreadPoolExecutor(max_workers=min(len(playlists), 8)) as workers:
                        ids = [identifier for page in workers.map(self.uploads, playlists) for identifier in page]
                    videos = self.videos(ids, newest=True, limit=_VIDEO_LIMIT)
            featured = next((video for video in videos if not video["madeForKids"]), None)
            source = "subscriptions" if featured is not None else None
            if featured is None:
                featured = self.liked_video()
                if featured is not None:
                    source = "likes"
            response = {"channelTitle": title, "videos": videos[:_RESULTS],
                        "featuredVideo": featured, "featuredSource": source}
            self._library = monotonic() + _LIBRARY_TTL, response
            return response

    def liked_video(self):
        try:
            rows = self.request("videos", part=_VIDEO_PARTS, myRating="like", maxResults=_VIDEO_LIMIT,
                                fields=_VIDEO_FIELDS)
        except YouTubeUnavailable:
            # An unavailable optional feed should leave subscription browsing usable.
            return None
        return next((video for _, video in _video_data(rows).values() if not video["madeForKids"]), None)

    def uploads(self, playlist):
        try:
            items = self.request("playlistItems", part="contentDetails", playlistId=playlist, maxResults=4,
                                 fields="items(contentDetails/videoId)")
        except YouTubePlaylistUnavailable:
            return []
        return [_mapping(item.get("contentDetails")).get("videoId") for item in items]

    def videos(self, ids, *, newest=False, allow_unlisted=False, limit=_RESULTS):
        identifiers = list(dict.fromkeys(item for item in ids if _matching(VIDEO_ID, item)))[:_VIDEO_LIMIT]
        if not identifiers:
            return []
        rows = self.request("videos", part=_VIDEO_PARTS, id=",".join(identifiers), fields=_VIDEO_FIELDS)
        videos = _video_data(rows, allow_unlisted=allow_unlisted)
        ordered = [videos[identifier] for identifier in identifiers if identifier in videos]
        if newest:
            ordered.sort(key=lambda item: item[0], reverse=True)
        return [item for _, item in ordered[:limit]]

    def request(self, resource, **params):
        access = self.access
        token = self.authorization()
        if not token:
            raise PluginAuthorizationRejected("Connect YouTube to browse videos.")
        headers = {"Accept": "application/json", "Authorization": "Bearer " + token}
        request = Request(_DATA_API + resource + "?" + urlencode(params), headers=headers)
        try:
            with build_opener(_NoRedirects()).open(request, timeout=5) as response:
                payload = response.read(524_289)
        except HTTPError as error:
            with error:
                status = error.code
            if status == 401 and access is not None:
                self.invalidate(access)
                raise PluginAuthorizationRejected("YouTube access expired. Reconnect in Plugins.") from None
            if status == 404 and resource == "playlistItems":
                raise YouTubePlaylistUnavailable("This channel’s uploads are unavailable.") from None
            if status in (403, 429):
                raise YouTubeUnavailable("YouTube denied this request or reached its API quota. Check the Google Cloud project or try again later.") from None
            raise YouTubeUnavailable("YouTube couldn’t complete this request. Try again later.") from None
        except (OSError, HTTPException):
            raise YouTubeUnavailable("Room Remote couldn’t reach YouTube. Try again later.") from None
        try:
            body = json.loads(payload) if len(payload) <= 524_288 else None
        except (ValueError, RecursionError):
            body = None
        items = _mapping(body).get("items")
        if not isinstance(items, list):
            raise YouTubeUnavailable("YouTube returned an unexpected response. Try again later.")
        return [item for item in items if isinstance(item, dict)]


ROOM_REMOTE_PLUGIN = ProviderPlugin(
    id="youtube", name="YouTube", category="Video", connection="cloud",
    fields=(PluginField("clientID", "Google OAuth Client ID"),
            PluginField("clientSecret", "Google OAuth Client Secret", "secret"),
            PluginField("redirectURI", "HTTPS callback URL")),
    factory=lambda config: YouTubeProvider(**config), normalize=dict,
    description="Watch videos in your dashboard and browse recent uploads from your YouTube subscriptions.",
)
