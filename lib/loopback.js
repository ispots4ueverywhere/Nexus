'use strict';

/*
 * Internal NEXUS relays (cloudflared tunnel target, XHTTP relay, backend
 * relay and the Xray inbound) are private hop-by-hop listeners. They must
 * stay bound to the loopback interface so they are never reachable from
 * outside the container; only the public listener on process.env.PORT is
 * exposed on all interfaces.
 */
const LOOPBACK_HOST = '127.0.0.1';

module.exports = { LOOPBACK_HOST };
