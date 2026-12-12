// Features ported from the TizenTube Cobalt Android fork
// (https://github.com/DominoLeChat/TizenTubeCobalt). patcher.py appends this
// file to inject.js, so it runs before the TizenTube userscript. Full-line //
// comments are stripped from the payload, like in inject.js.
//
// 1. Best audio stream: in each player response, keep only the
//    highest-bitrate AAC/Opus stream of each audio track (non-DRC preferred),
//    so the player can't settle for a lower one, e.g. Opus 251 when a
//    256 kb/s Premium stream (itag 141 or 774) is offered. AC-3/E-AC-3 and
//    video streams are left alone. On by default; switch in the player's
//    settings panel ("Meilleur flux audio"), used from the next video.
//
// 2. Debug overlay, like YouTube's "Stats for nerds": video codec,
//    resolution, frame rate, itag, measured and announced bitrates, network
//    throughput, dropped frames, buffer, audio stream, Apple TV model, MuTube
//    caps and where the TizenTube userscript came from. Shown and hidden with
//    "Surimpression de debogage" in the player's settings panel; off at each
//    launch. The Android version also shows native decoder, audio effects and
//    CPU figures; those come from Cobalt's native code and have no equivalent
//    here.
//
// Both items are added to the player's settings popup (quality, speed...)
// through the TV app's resolveCommand(), like the userscript's own items.
(function () {
'use strict';
if (window.__mutubeExtras) return;
window.__mutubeExtras = true;

var BEST_AUDIO_KEY = 'mutubeBestAudioStream';
var REFRESH_MS = 1000;

function bestAudioEnabled() {
  try {
    return window.localStorage.getItem(BEST_AUDIO_KEY) !== 'off';
  } catch (e) {
    return true;
  }
}
function setBestAudioEnabled(on) {
  try {
    window.localStorage.setItem(BEST_AUDIO_KEY, on ? 'on' : 'off');
  } catch (e) {}
}

// ---------------------------------------------------------------------------
// Best audio stream.
function isAudio(format) {
  return format && typeof format.mimeType === 'string' &&
         format.mimeType.indexOf('audio/') === 0;
}
function bitrateOf(format) {
  return format.averageBitrate || format.bitrate || 0;
}
function describe(format) {
  return format.itag + ' ' + format.mimeType.replace(/^audio\//, '')
             .replace(/; codecs="(.*)"/, ' $1') + ' ' +
         Math.round(bitrateOf(format) / 1000) + 'k' +
         (format.isDrc ? ' drc' : '') +
         (format.audioTrack ? ' [' + format.audioTrack.id + ']' : '');
}
function isSupported(format) {
  try {
    return !window.MediaSource || !MediaSource.isTypeSupported ||
           MediaSource.isTypeSupported(format.mimeType);
  } catch (e) {
    return true;
  }
}
function keepBestAudio(streamingData) {
  if (!bestAudioEnabled()) return;
  var formats = streamingData.adaptiveFormats;
  var groups = {};
  var audio = [];
  for (var i = 0; i < formats.length; i++) {
    var format = formats[i];
    if (!isAudio(format)) continue;
    audio.push(format);
    if (!/opus|mp4a/.test(format.mimeType) || !isSupported(format)) continue;
    var track = (format.audioTrack && format.audioTrack.id) || '';
    (groups[track] = groups[track] || []).push(format);
  }
  if (audio.length === 0) return;
  var removed = [];
  for (var t in groups) {
    var group = groups[t];
    var pool = group.filter(function (f) { return !f.isDrc; });
    if (pool.length === 0) pool = group;
    var best = pool[0];
    for (var j = 1; j < pool.length; j++) {
      if (bitrateOf(pool[j]) > bitrateOf(best)) best = pool[j];
    }
    for (var k = 0; k < group.length; k++) {
      if (group[k] !== best) removed.push(group[k]);
    }
  }
  console.info('[MuTube audio] streams offered: ' + audio.map(describe).join(', '));
  if (removed.length === 0) return;
  streamingData.adaptiveFormats = formats.filter(function (f) {
    return removed.indexOf(f) === -1;
  });
  console.info('[MuTube audio] kept: ' +
               streamingData.adaptiveFormats.filter(isAudio).map(describe).join(', '));
}

// ---------------------------------------------------------------------------
// Formats offered by YouTube (itag, announced bitrate), to name the streams
// being played in the overlay.
var formats = [];
function rememberFormats(streamingData) {
  var list = streamingData.adaptiveFormats;
  var kept = [];
  for (var i = 0; i < list.length && kept.length < 80; i++) {
    var f = list[i];
    if (!f || typeof f.mimeType !== 'string') continue;
    kept.push({
      itag: f.itag,
      mime: f.mimeType,
      bitrate: bitrateOf(f),
      height: f.height || 0,
      quality: f.qualityLabel || '',
      drc: !!f.isDrc
    });
  }
  formats = kept;
}

var previousParse = JSON.parse;
JSON.parse = function () {
  var result = previousParse.apply(this, arguments);
  try {
    if (result && result.streamingData &&
        Array.isArray(result.streamingData.adaptiveFormats)) {
      keepBestAudio(result.streamingData);
      rememberFormats(result.streamingData);
    }
  } catch (e) {
    console.warn('[MuTube] player response hook:', e);
  }
  return result;
};

function codecFamily(text) {
  var m = /(avc1|av01|vp09|vp9|vp8|hev1|hvc1|mp4a|opus|ec-3|ac-3|vorbis)/i.exec(text || '');
  if (!m) return '';
  var c = m[1].toLowerCase();
  return c === 'vp09' ? 'vp9' : c === 'hvc1' ? 'hev1' : c;
}
function findFormat(type, mime, height) {
  var family = codecFamily(mime);
  var best = null;
  for (var i = 0; i < formats.length; i++) {
    var f = formats[i];
    if (f.mime.indexOf(type + '/') !== 0) continue;
    if (family && codecFamily(f.mime) !== family) continue;
    if (type === 'video' && height && f.height !== height) continue;
    if (!best || (type === 'audio' && !f.drc && best.drc)) best = f;
  }
  return best;
}

// ---------------------------------------------------------------------------
// Media Source accounting: bytes appended / seconds of media they added =
// media bitrate; bytes appended / wall time = network throughput.
var streams = {video: null, audio: null};
var INFO_KEY = '__mutubeDebugInfo';

function bufferedSeconds(sourceBuffer) {
  try {
    var ranges = sourceBuffer.buffered;
    var total = 0;
    for (var i = 0; i < ranges.length; i++) total += ranges.end(i) - ranges.start(i);
    return total;
  } catch (e) {
    return -1;
  }
}
function onUpdateEnd(info, sourceBuffer) {
  var total = bufferedSeconds(sourceBuffer);
  if (total < 0) return;
  var added = total - info.bufferedTotal;
  info.bufferedTotal = total;
  if (info.pendingBytes > 0 && added > 0.05 && added < 60) {
    info.samples.push([info.pendingBytes, added]);
    if (info.samples.length > 12) info.samples.shift();
  }
  info.pendingBytes = 0;
}
(function hookMediaSource() {
  var MS = window.MediaSource;
  var SB = window.SourceBuffer;
  if (!MS || !SB || !MS.prototype.addSourceBuffer || !SB.prototype.appendBuffer) return;
  var addSourceBuffer = MS.prototype.addSourceBuffer;
  MS.prototype.addSourceBuffer = function (mime) {
    var sourceBuffer = addSourceBuffer.apply(this, arguments);
    try {
      var type = /^\s*audio\//i.test(mime) ? 'audio' : /^\s*video\//i.test(mime) ? 'video' : null;
      if (type && sourceBuffer) {
        var info = {mime: String(mime), pendingBytes: 0, bufferedTotal: 0, samples: [], network: []};
        sourceBuffer[INFO_KEY] = info;
        streams[type] = info;
        sourceBuffer.addEventListener('updateend', function () { onUpdateEnd(info, sourceBuffer); });
      }
    } catch (e) {}
    return sourceBuffer;
  };
  var appendBuffer = SB.prototype.appendBuffer;
  SB.prototype.appendBuffer = function (data) {
    var info = this[INFO_KEY];
    if (info && data) {
      var bytes = data.byteLength || 0;
      info.pendingBytes += bytes;
      info.network.push([Date.now(), bytes]);
      if (info.network.length > 200) info.network.shift();
    }
    return appendBuffer.apply(this, arguments);
  };
})();

function mediaBitrate(info) {
  if (!info || info.samples.length === 0) return 0;
  var bytes = 0, seconds = 0;
  for (var i = 0; i < info.samples.length; i++) {
    bytes += info.samples[i][0];
    seconds += info.samples[i][1];
  }
  return seconds > 0 ? bytes * 8 / seconds : 0;
}
function networkBitrate(info, now) {
  if (!info) return 0;
  var bytes = 0;
  for (var i = 0; i < info.network.length; i++) {
    if (now - info.network[i][0] <= 10000) bytes += info.network[i][1];
  }
  return bytes * 8 / 10;
}

// ---------------------------------------------------------------------------
// Formatting.
function fixed(value, decimals) {
  return value.toFixed(decimals).replace('.', ',');
}
function rate(bitsPerSecond) {
  if (!(bitsPerSecond > 0)) return '—';
  if (bitsPerSecond >= 1e6) return fixed(bitsPerSecond / 1e6, 2) + ' Mb/s';
  return Math.round(bitsPerSecond / 1000) + ' kb/s';
}
function codecOf(mime) {
  var m = /codecs="?([^";]+)/.exec(mime || '');
  return m ? m[1] : (mime || '?');
}
function bufferAhead(video) {
  try {
    var t = video.currentTime;
    for (var i = 0; i < video.buffered.length; i++) {
      if (video.buffered.start(i) <= t + 0.1 && video.buffered.end(i) >= t) {
        return video.buffered.end(i) - t;
      }
    }
  } catch (e) {}
  return 0;
}
function frameCounts(video) {
  try {
    if (typeof video.getVideoPlaybackQuality === 'function') {
      var q = video.getVideoPlaybackQuality();
      return {dropped: q.droppedVideoFrames || 0, total: q.totalVideoFrames || 0};
    }
  } catch (e) {}
  return {dropped: video.webkitDroppedFrameCount || 0, total: video.webkitDecodedFrameCount || 0};
}

// ---------------------------------------------------------------------------
// The overlay.
var WARN = '#ffcc4d';
var BAD = '#ff6b6b';
var NORMAL = '#e8e8e8';
var HEAD = '#8ab4f8';

var box = null;
var lineNodes = [];
var timer = 0;
var last = null;

function createBox() {
  box = document.createElement('div');
  box.id = 'mutube-debug-overlay';
  box.style.cssText = 'position:fixed;top:2.5%;right:1.5%;z-index:2147483647;max-width:46%;' +
      'padding:10px 14px;border-radius:8px;background:rgba(0,0,0,0.74);color:' + NORMAL + ';' +
      'font:20px/1.38 Menlo,"Courier New",monospace;white-space:pre-wrap;pointer-events:none';
  (document.body || document.documentElement).appendChild(box);
}

function render(lines) {
  if (!box || !box.parentNode) createBox();
  for (var i = 0; i < lines.length; i++) {
    var node = lineNodes[i];
    if (!node) {
      node = lineNodes[i] = document.createElement('div');
      box.appendChild(node);
    }
    if (node.textContent !== lines[i][0]) node.textContent = lines[i][0];
    var color = lines[i][1] || NORMAL;
    if (node.style.color !== color) node.style.color = color;
    if (node.style.display) node.style.display = '';
  }
  for (var j = lines.length; j < lineNodes.length; j++) lineNodes[j].style.display = 'none';
}

function collect() {
  var now = Date.now();
  var state = window.__mutubeState || {};
  var lines = [];
  lines.push(['MuTube · débogage · ' + (state.model || '?'), HEAD]);
  lines.push(['  TizenTube : ' + (window.__mutubeUserScriptSource || 'pas encore chargé'),
              window.__mutubeUserScriptSource ? NORMAL : WARN]);
  lines.push(['  Limites : ' + (state.hdBox ? 'Apple TV HD' : state.capOn ? '4K60 bloquée' : 'aucune') +
              (state.avoidAv1 ? ' · AV1 évité' : '') +
              ' · meilleur flux audio ' + (bestAudioEnabled() ? 'oui' : 'non')]);

  var video = document.querySelector('video');
  var vinfo = streams.video;
  if (video && video.videoWidth) {
    var counts = frameCounts(video);
    var fps = 0, droppedPerSecond = 0;
    if (last && last.video === video && now > last.time) {
      var dt = (now - last.time) / 1000;
      fps = Math.max(0, counts.total - last.total) / dt;
      droppedPerSecond = Math.max(0, counts.dropped - last.dropped) / dt;
    }
    var vformat = vinfo && findFormat('video', vinfo.mime, video.videoHeight);
    lines.push(['VIDÉO  ' + (vinfo ? codecOf(vinfo.mime) : '?') + ' ' +
                video.videoWidth + '×' + video.videoHeight +
                (fps ? ' · ' + Math.round(fps) + ' i/s' : '') +
                (vformat ? ' · itag ' + vformat.itag + (vformat.quality ? ' ' + vformat.quality : '') : ''),
                HEAD]);
    lines.push(['  Débit ' + rate(mediaBitrate(vinfo)) +
                (vformat && vformat.bitrate ? ' (annoncé ' + rate(vformat.bitrate) + ')' : '') +
                ' · réseau ' + rate(networkBitrate(vinfo, now) + networkBitrate(streams.audio, now))]);
    var percent = counts.total ? 100 * counts.dropped / counts.total : 0;
    lines.push(['  Images perdues ' + counts.dropped + ' / ' + counts.total +
                ' (' + fixed(percent, 2) + ' %)' +
                (droppedPerSecond > 0 ? ' · +' + fixed(droppedPerSecond, 1) + '/s' : ''),
                droppedPerSecond >= 1 ? BAD : droppedPerSecond > 0 ? WARN : NORMAL]);
    var ahead = bufferAhead(video);
    lines.push(['  Tampon ' + fixed(ahead, 1) + ' s' +
                (video.playbackRate !== 1 ? ' · vitesse ' + video.playbackRate + '×' : '') +
                (video.paused ? ' · en pause' : ''),
                !video.paused && ahead < 2 ? WARN : NORMAL]);
    last = {video: video, time: now, total: counts.total, dropped: counts.dropped};
  } else {
    lines.push(['VIDÉO  aucune lecture en cours', HEAD]);
    last = null;
  }

  var ainfo = streams.audio;
  var aformat = ainfo && findFormat('audio', ainfo.mime, 0);
  lines.push(['AUDIO  ' + (ainfo ? codecOf(ainfo.mime) : '—') +
              (aformat ? ' · itag ' + aformat.itag : ''), HEAD]);
  if (ainfo || aformat) {
    lines.push(['  Débit ' + rate(mediaBitrate(ainfo)) +
                (aformat && aformat.bitrate ? ' (annoncé ' + rate(aformat.bitrate) + ')' : '')]);
  }
  var heap = window.performance && window.performance.memory;
  if (heap && heap.usedJSHeapSize) {
    lines.push(['MÉM    tas JavaScript ' + Math.round(heap.usedJSHeapSize / 1048576) + ' Mo', HEAD]);
  }
  return lines;
}

function tick() {
  if (document.hidden) return;
  try {
    render(collect());
  } catch (e) {
    render([['MuTube débogage : ' + e, BAD]]);
  }
}
function show() {
  if (timer) return;
  last = null;
  tick();
  timer = setInterval(tick, REFRESH_MS);
}
function hide() {
  if (timer) clearInterval(timer);
  timer = 0;
  if (box && box.parentNode) box.parentNode.removeChild(box);
  box = null;
  lineNodes = [];
}

// ---------------------------------------------------------------------------
// Player settings panel items.
var OVERLAY_ITEM = 'mutube-debug-overlay-item';
var AUDIO_ITEM = 'mutube-best-audio-item';
var OVERLAY_COMMAND = 'mutubeDebugOverlayToggle';
var AUDIO_COMMAND = 'mutubeBestAudioToggle';

function upsertItem(items, id, title, subtitle, icon, command) {
  for (var i = 0; i < items.length; i++) {
    // The app may reuse the same popup command: refresh, don't duplicate.
    if (items[i] && items[i].mutubeItem === id) {
      items[i].compactLinkRenderer.subtitle = {simpleText: subtitle};
      return;
    }
  }
  var endpoint = {};
  endpoint[command] = true;
  items.push({
    mutubeItem: id,
    compactLinkRenderer: {
      title: {simpleText: title},
      subtitle: {simpleText: subtitle},
      icon: {iconType: icon},
      serviceEndpoint: endpoint
    }
  });
}

function addPlayerItems(command) {
  var popup = command && command.openPopupAction;
  if (!popup || popup.uniqueId !== 'playback-settings') return;
  var list;
  try {
    list = popup.popup.overlaySectionRenderer.overlay.overlayTwoPanelRenderer
               .actionPanel.overlayPanelRenderer.content.overlayPanelItemListRenderer;
  } catch (e) {
    return;
  }
  if (!list || !Array.isArray(list.items)) return;
  upsertItem(list.items, AUDIO_ITEM, 'Meilleur flux audio',
             bestAudioEnabled() ? 'Activé' : 'Désactivé', 'MUSIC', AUDIO_COMMAND);
  upsertItem(list.items, OVERLAY_ITEM, 'Surimpression de débogage',
             timer ? 'Affichée' : 'Masquée', 'INFO', OVERLAY_COMMAND);
}

// Hooks the TV app's resolveCommand(), like the userscript does. Whatever the
// order of the hooks, the items are added once (by id) and the commands,
// which only this hook knows, are passed on by the others until they get here.
function hookResolveCommand() {
  var apps = window._yttv;
  if (!apps) return;
  for (var name in apps) {
    var app = apps[name];
    var instance = app && app.instance;
    if (!instance || typeof instance.resolveCommand !== 'function') continue;
    if (instance.resolveCommand.mutubeHooked) return;
    var original = instance.resolveCommand;
    var hooked = function (command, options) {
      try {
        if (command && (command[OVERLAY_COMMAND] || command[AUDIO_COMMAND])) {
          if (command[OVERLAY_COMMAND]) {
            window.__mutubeDebugOverlay.toggle();
          } else {
            setBestAudioEnabled(!bestAudioEnabled());
          }
          original.call(this, {signalAction: {signal: 'POPUP_BACK'}}, options);
          return true;
        }
        addPlayerItems(command);
      } catch (e) {
        console.warn('[MuTube] menu hook:', e);
      }
      return original.apply(this, arguments);
    };
    hooked.mutubeHooked = true;
    instance.resolveCommand = hooked;
    return;
  }
}
setInterval(hookResolveCommand, 500);

window.__mutubeDebugOverlay = {
  show: show,
  hide: hide,
  toggle: function () { if (timer) hide(); else show(); },
  snapshot: function () {
    return {video: streams.video, audio: streams.audio, formats: formats,
            userScript: window.__mutubeUserScriptSource, state: window.__mutubeState};
  },
  // For tests.
  keepBestAudio: keepBestAudio,
  collect: collect
};
})();
