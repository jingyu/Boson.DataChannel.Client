/*
 * Copyright (c) 2026 bosonnetwork.io
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

package io.bosonnetwork.datachannel;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;

/**
 * Asynchronous supplier of STUN and TURN servers for a single {@link DataChannel} session.
 *
 * <p>Invoked once per session before ICE candidate gathering starts. Implementations backed by
 * Boson TURN REST credentials (see {@link BosonIceServerProvider}) must fetch fresh credentials per
 * call rather than caching across sessions.
 */
@FunctionalInterface
public interface IceServerProvider {
	/**
	 * Resolves the list of STUN and TURN servers for a new channel session.
	 *
	 * @return a future completing with the server list (possibly empty for LAN/host-only ICE)
	 */
	CompletableFuture<List<IceServer>> getIceServers();

	/**
	 * Returns a provider that always supplies an empty server list (host candidates only).
	 *
	 * @return a no-server provider
	 */
	static IceServerProvider none() {
		return () -> CompletableFuture.completedFuture(Collections.emptyList());
	}

	/**
	 * Returns a provider that always supplies a fixed snapshot of servers.
	 *
	 * @param servers STUN/TURN servers
	 * @return a static server provider
	 */
	static IceServerProvider of(List<IceServer> servers) {
		Objects.requireNonNull(servers, "servers");
		List<IceServer> copy = Collections.unmodifiableList(new ArrayList<>(servers));
		return () -> CompletableFuture.completedFuture(copy);
	}
}
