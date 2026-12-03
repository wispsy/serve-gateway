const byId = (name) => document.getElementById(name);
const isHandle = (value) => typeof value === "string" && /^[a-f0-9]{32}$/.test(value);
const bytes = (value) => new TextEncoder().encode(value).length;

class PeerDemo {
  constructor(settings) {
    this.settings = settings;
    this.ws = this.pc = this.channel = null;
    this.peer = this.negotiation = this.waitingOffer = null;
    this.pending = new Map();
    this.sequence = 0;
    this.events = [];
    this.processing = false;
    this.creating = null;
    this.localIce = [];
    this.remoteIce = [];
    this.waitingIce = [];
    this.metrics = { attempts: 0, incoming: 0, timeouts: 0, sent: 0, received: 0, connections: 0 };
    this.bind();
  }

  bind() {
    byId("login").addEventListener("submit", async (event) => {
      event.preventDefault();
      byId("connect").disabled = true;
      try {
        await this.connect(byId("identity").value, byId("key").value);
      } catch { this.notice("Could not connect to discovery."); }
      finally { byId("key").value = ""; byId("connect").disabled = byId("signaling-status").dataset.state === "online"; }
    });
    byId("disconnect-signaling").addEventListener("click", () => this.disconnectSignaling());
    byId("refresh").addEventListener("click", () => this.refresh().catch(() => this.notice("Could not refresh peers.")));
    byId("link").addEventListener("click", () => this.openLink(byId("peer").value).catch(() => this.notice("Could not open a peer link.")));
    byId("accept").addEventListener("click", () => {
      if (this.waitingOffer) this.accept(this.waitingOffer).catch(() => this.failLink("Link failed"));
    });
    byId("close-link").addEventListener("click", () => this.closeLink());
    byId("message-form").addEventListener("submit", (event) => {
      event.preventDefault();
      try { this.send(byId("message").value); }
      catch { this.notice("The peer link could not send that message."); }
    });
    window.addEventListener("pagehide", () => { this.disconnectSignaling(); this.resetLink(); });
  }

  notice(text) { byId("notice").textContent = text; }
  signalState(state) {
    byId("signaling-status").dataset.state = state;
    byId("signaling-status").textContent = state === "online" ? "Discovery connected" : "Discovery offline";
    for (const name of ["disconnect-signaling", "refresh", "link"]) byId(name).disabled = state !== "online";
    byId("connect").disabled = state === "online";
  }
  linkState(state, text) {
    byId("link-status").dataset.state = state;
    byId("link-status").textContent = text;
    byId("send").disabled = state !== "connected";
    byId("close-link").disabled = state === "idle" || state === "timeout";
  }

  async connect(identity, key) {
    this.closeLink();
    this.disconnectSignaling();
    const result = await fetch("/session", { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ identity, key }) });
    if (!result.ok) throw new Error("authentication_failed");
    const url = new URL("/signal", location.href);
    url.protocol = location.protocol === "https:" ? "wss:" : "ws:";
    this.sequence = 0;
    const ws = new WebSocket(url, "serve-gateway.signaling.v1");
    this.ws = ws;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => { ws.close(); reject(new Error("signaling_timeout")); }, this.settings.request_ms);
      ws.onmessage = (event) => {
        if (this.ws !== ws) return;
        try {
          if (typeof event.data !== "string" || bytes(event.data) > this.settings.max_packet_bytes) throw new Error("packet_size");
          const packet = JSON.parse(event.data);
          if (packet.v !== 1 || typeof packet.op !== "string") throw new Error("packet_version");
          if (packet.op === "ready") {
            if (this.peer !== null || !isHandle(packet.peer)) throw new Error("peer_handle");
            this.peer = packet.peer;
            byId("own-handle").textContent = this.peer;
            this.signalState("online");
            this.notice("");
            clearTimeout(timer);
            this.ping = setInterval(() => this.request("ping").catch(() => this.disconnectSignaling()), this.settings.ping_ms);
            resolve();
          } else if (Number.isSafeInteger(packet.seq)) {
            if (!["peers", "offered", "sent", "pong", "cancelled", "error"].includes(packet.op)) throw new Error("reply_envelope");
            const pending = this.pending.get(packet.seq);
            if (!pending) return;
            this.pending.delete(packet.seq);
            clearTimeout(pending.timer);
            packet.op === "error" ? pending.reject(new Error("signaling_refused")) : pending.resolve(packet);
          } else {
            if (!["offer", "answer", "ice", "cancelled"].includes(packet.op) || !isHandle(packet.negotiation) ||
                packet.op !== "cancelled" && !isHandle(packet.from)) throw new Error("signal_envelope");
            if (this.events.length >= 64) throw new Error("event_budget");
            this.events.push(packet);
            this.drain();
          }
        } catch { clearTimeout(timer); reject(new Error("invalid_response")); this.notice("Discovery sent an invalid response."); this.disconnectSignaling(); }
      };
      ws.onclose = () => {
        clearTimeout(timer);
        if (this.ws !== ws) return;
        this.ws = null;
        clearInterval(this.ping);
        this.rejectPending();
        this.signalState("offline");
        if (this.pc && this.channel?.readyState !== "open" || this.waitingOffer) this.failLink("Discovery disconnected");
        reject(new Error("signaling_closed"));
      };
      ws.onerror = () => reject(new Error("signaling_failed"));
    });
  }

  rejectPending() {
    for (const entry of this.pending.values()) { clearTimeout(entry.timer); entry.reject(new Error("signaling_closed")); }
    this.pending.clear();
  }
  disconnectSignaling() {
    const ws = this.ws;
    this.ws = null;
    if (ws) ws.close();
    clearInterval(this.ping);
    this.rejectPending();
    this.events = [];
    this.peer = null;
    byId("own-handle").textContent = "—";
    byId("peer").replaceChildren(new Option("Select a visible peer", ""));
    this.signalState("offline");
    if (this.pc && this.channel?.readyState !== "open" || this.waitingOffer) this.failLink("Discovery disconnected");
  }
  request(op, values = {}) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN || this.pending.size >= 64 || this.sequence >= Number.MAX_SAFE_INTEGER) {
      return Promise.reject(new Error("signaling_unavailable"));
    }
    const seq = this.sequence + 1;
    const raw = JSON.stringify({ v: 1, op, seq, ...values });
    if (bytes(raw) > this.settings.max_packet_bytes) return Promise.reject(new Error("packet_budget"));
    this.sequence = seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(seq); reject(new Error("command_timeout")); }, this.settings.request_ms);
      this.pending.set(seq, { resolve, reject, timer });
      try { this.ws.send(raw); }
      catch { clearTimeout(timer); this.pending.delete(seq); reject(new Error("signaling_unavailable")); }
    });
  }

  async refresh() {
    const result = await this.request("discover");
    if (result.op !== "peers" || !Array.isArray(result.peers) || result.peers.length > 32 || !result.peers.every(isHandle)) throw new Error("discovery_envelope");
    byId("peer").replaceChildren(new Option("Select a visible peer", ""));
    for (const peer of result.peers) byId("peer").add(new Option(peer.slice(0, 12), peer));
    this.notice(result.peers.length ? "" : "No allowed peers are connected.");
    return result.peers;
  }

  async drain() {
    if (this.processing) return;
    this.processing = true;
    try {
      while (this.events.length) {
        const packet = this.events.shift();
        if (packet.op === "offer") {
          if (typeof packet.description !== "string" || bytes(packet.description) > 32768) throw new Error("description_budget");
          if (this.pc || this.waitingOffer || this.creating) { this.request("cancel", { negotiation: packet.negotiation }).catch(() => {}); continue; }
          this.metrics.incoming++;
          this.waitingOffer = packet;
          this.waitingIce = [];
          this.armTimeout();
          if (byId("auto-answer").checked) await this.accept(packet);
          else { byId("accept").disabled = false; this.linkState("waiting", "Incoming link awaits acceptance"); }
        } else if (packet.op === "answer" && packet.negotiation === this.negotiation && this.pc) {
          if (typeof packet.description !== "string" || bytes(packet.description) > 32768) throw new Error("description_budget");
          const pc = this.pc;
          try {
            await pc.setRemoteDescription({ type: "answer", sdp: packet.description });
            if (this.pc === pc) await this.flushRemote();
          } catch { if (this.pc === pc) this.failLink("Link refused"); }
        } else if (packet.op === "ice") {
          if (packet.negotiation === this.negotiation && this.pc) {
            if (++this.remoteCount > this.settings.max_candidates) throw new Error("candidate_budget");
            const pc = this.pc;
            try {
              if (pc.remoteDescription) await pc.addIceCandidate(packet.candidate);
              else this.queue(this.remoteIce, packet.candidate);
            } catch { if (this.pc === pc) this.failLink("Link candidate failed"); }
          } else if (packet.negotiation === this.waitingOffer?.negotiation) this.queue(this.waitingIce, packet.candidate);
        } else if (packet.op === "cancelled" && [this.negotiation, this.waitingOffer?.negotiation].includes(packet.negotiation)) {
          this.failLink("Link cancelled");
        }
      }
    } catch { this.failLink("Link failed"); }
    finally { this.processing = false; }
  }

  queue(target, candidate) {
    if (target.length >= this.settings.max_candidates) throw new Error("candidate_budget");
    target.push(candidate);
  }
  async makePeer() {
    if (this.pc || this.creating) throw new Error("link_unavailable");
    const pending = { controller: new AbortController() };
    this.creating = pending;
    const timer = setTimeout(() => pending.controller.abort(), this.settings.request_ms);
    let configuration;
    try {
      configuration = await this.peerSettings(pending.controller.signal);
      if (this.creating !== pending || !this.ws) throw new Error("link_cancelled");
    } catch (error) {
      if (this.creating === pending) this.failLink("Link configuration unavailable");
      throw error;
    } finally {
      clearTimeout(timer);
      if (this.creating === pending) this.creating = null;
    }
    const pc = new RTCPeerConnection(configuration);
    this.pc = pc;
    this.localIce = [];
    this.remoteIce = [];
    this.sendingIce = false;
    this.localCount = this.remoteCount = 0;
    pc.onicecandidate = (event) => {
      if (this.pc !== pc) return;
      try {
        if (++this.localCount > this.settings.max_candidates) throw new Error("candidate_budget");
        this.queue(this.localIce, event.candidate ? event.candidate.toJSON() : null);
        this.flushIce(pc);
      } catch { this.failLink("Link candidate limit reached"); }
    };
    pc.ondatachannel = (event) => { if (this.pc === pc) this.attachChannel(event.channel, pc); };
    pc.onconnectionstatechange = () => {
      if (this.pc === pc && ["failed", "closed"].includes(pc.connectionState)) this.failLink("Peer link closed");
    };
    this.linkState("connecting", "Opening peer link…");
    this.armTimeout();
    return pc;
  }

  async peerSettings(signal) {
    const response = await fetch("/relay-settings", { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: "{}",
      signal });
    if (!response.ok) throw new Error("relay_settings_unavailable");
    const value = await response.json();
    if (!value.rtc || !Array.isArray(value.rtc.iceServers) || value.rtc.iceServers.length > 4 ||
        !["all", "relay"].includes(value.rtc.iceTransportPolicy)) throw new Error("relay_settings_invalid");
    return value.rtc;
  }

  attachChannel(channel, pc) {
    if (this.channel && this.channel !== channel) { channel.close(); return; }
    this.channel = channel;
    channel.onopen = () => {
      if (this.pc !== pc) return;
      clearTimeout(this.linkTimer);
      this.metrics.connections++;
      this.linkState("connected", "Peer link connected");
      this.notice("");
    };
    channel.onmessage = (event) => {
      if (this.pc !== pc) return;
      if (typeof event.data !== "string" || bytes(event.data) > 65536) { this.failLink("Invalid peer message"); return; }
      this.metrics.received++;
      this.message("Received", event.data);
    };
    channel.onclose = () => { if (this.pc === pc) this.failLink("Peer link closed"); };
  }

  async openLink(target) {
    if (!isHandle(target) || this.pc || this.waitingOffer) throw new Error("link_unavailable");
    this.notice("");
    this.metrics.attempts++;
    const pc = await this.makePeer();
    try {
      this.attachChannel(pc.createDataChannel("messages", { ordered: true }), pc);
      await pc.setLocalDescription(await pc.createOffer());
      if (this.pc !== pc) return;
      const result = await this.request("offer", { to: target, description: pc.localDescription.sdp });
      if (this.pc !== pc) return;
      if (result.op !== "offered" || !isHandle(result.negotiation)) throw new Error("offer_envelope");
      this.negotiation = result.negotiation;
      this.flushIce(pc);
    } catch { if (this.pc === pc) this.failLink("Link refused"); }
  }

  async accept(packet) {
    this.waitingOffer = null;
    const earlyIce = this.waitingIce;
    this.waitingIce = [];
    byId("accept").disabled = true;
    this.negotiation = packet.negotiation;
    const pc = await this.makePeer();
    this.remoteIce = earlyIce;
    this.remoteCount = earlyIce.length;
    try {
      await pc.setRemoteDescription({ type: "offer", sdp: packet.description });
      if (this.pc !== pc) return;
      await this.flushRemote();
      await pc.setLocalDescription(await pc.createAnswer());
      if (this.pc !== pc) return;
      await this.request("answer", { negotiation: this.negotiation, description: pc.localDescription.sdp });
      if (this.pc === pc) this.flushIce(pc);
    } catch { if (this.pc === pc) this.failLink("Link refused"); }
  }

  async flushRemote() {
    const pc = this.pc;
    while (this.remoteIce.length && this.pc === pc && pc.remoteDescription) await pc.addIceCandidate(this.remoteIce.shift());
  }
  async flushIce(pc) {
    if (this.sendingIce || !this.negotiation || this.pc !== pc) return;
    this.sendingIce = true;
    try {
      while (this.localIce.length && this.pc === pc) {
        const candidate = this.localIce.shift();
        await this.request("ice", { negotiation: this.negotiation, candidate });
      }
    } catch { if (this.pc === pc && this.channel?.readyState !== "open") this.failLink("Link negotiation failed"); }
    finally { if (this.pc === pc) this.sendingIce = false; }
  }

  armTimeout() {
    clearTimeout(this.linkTimer);
    this.linkTimer = setTimeout(() => {
      const key = this.negotiation || this.waitingOffer?.negotiation;
      this.metrics.timeouts++;
      this.resetLink();
      this.linkState("timeout", "Link timed out. Try again.");
      if (key) this.request("cancel", { negotiation: key }).catch(() => {});
    }, this.settings.negotiation_ms);
  }
  resetLink() {
    clearTimeout(this.linkTimer);
    if (this.creating) this.creating.controller.abort();
    this.creating = null;
    const pc = this.pc;
    this.pc = this.channel = this.negotiation = this.waitingOffer = null;
    this.localIce = this.remoteIce = this.waitingIce = [];
    byId("accept").disabled = true;
    if (pc) pc.close();
    this.linkState("idle", "No peer link");
  }
  failLink(text) { this.resetLink(); this.linkState("idle", text); }
  closeLink() {
    const key = this.negotiation || this.waitingOffer?.negotiation;
    this.resetLink();
    if (key) this.request("cancel", { negotiation: key }).catch(() => {});
  }
  message(label, text) {
    const item = document.createElement("li");
    item.textContent = `${label}: ${text}`;
    byId("messages").append(item);
    while (byId("messages").childElementCount > 20) byId("messages").firstElementChild.remove();
  }
  send(text) {
    if (typeof text !== "string" || bytes(text) > 65536 || this.channel?.readyState !== "open" || this.channel.bufferedAmount > 65536) throw new Error("data_budget");
    this.channel.send(text);
    this.metrics.sent++;
    this.message("Sent", text);
  }
  async proof() {
    if (!this.pc) return { state: "closed" };
    const stats = await this.pc.getStats();
    let pair;
    for (const row of stats.values()) {
      if (row.type === "transport" && row.selectedCandidatePairId) pair = stats.get(row.selectedCandidatePairId);
    }
    if (!pair) pair = [...stats.values()].find((row) => row.type === "candidate-pair" && row.state === "succeeded" && row.nominated);
    return { state: this.pc.connectionState, channel: this.channel?.readyState,
      local_type: pair ? stats.get(pair.localCandidateId)?.candidateType : null,
      remote_type: pair ? stats.get(pair.remoteCandidateId)?.candidateType : null };
  }
}

try {
  const settings = await (await fetch("/settings")).json();
  window.demo = new PeerDemo(settings);
} catch { byId("notice").textContent = "Could not load this example."; }
