/*
 * Copyright 2002-2018 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.web.reactive.resource;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

import org.springframework.cache.Cache;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.mock.web.test.server.MockServerWebExchange;

import static org.junit.Assert.*;
import static org.springframework.mock.http.server.reactive.test.MockServerHttpRequest.*;

/**
 * Unit tests for {@link CachingResourceResolver}.
 *
 * @author Rossen Stoyanchev
 */
public class CachingResourceResolverTests {

	private static final Duration TIMEOUT = Duration.ofSeconds(5);


	private Cache cache;

	private CachingResourceResolver cachingResolver;

	private ResourceResolverChain chain;

	private List<Resource> locations;


	@Before
	public void setup() {

		this.cache = new ConcurrentMapCache("resourceCache");

		List<ResourceResolver> resolvers = new ArrayList<>();
		this.cachingResolver = new CachingResourceResolver(this.cache);
		resolvers.add(this.cachingResolver);
		resolvers.add(new EncodedResourceResolver());
		resolvers.add(new PathResourceResolver());
		this.chain = new DefaultResourceResolverChain(resolvers);

		this.locations = new ArrayList<>();
		this.locations.add(new ClassPathResource("test/", getClass()));
	}


	@Test
	public void resolveResourceInternal() {
		Resource expected = new ClassPathResource("test/bar.css", getClass());
		MockServerWebExchange exchange = MockServerWebExchange.from(get(""));
		Resource actual = this.chain.resolveResource(exchange, "bar.css", this.locations).block(TIMEOUT);

		assertNotSame(expected, actual);
		assertEquals(expected, actual);
	}

	@Test
	public void resolveResourceInternalFromCache() {
		Resource expected = Mockito.mock(Resource.class);
		this.cache.put(this.cachingResolver.computeKey(null, "bar.css", this.locations), expected);

		MockServerWebExchange exchange = MockServerWebExchange.from(get(""));
		Resource actual = this.chain.resolveResource(exchange, "bar.css", this.locations).block(TIMEOUT);

		assertSame(expected, actual);
	}

	@Test
	public void resolveResourceInternalNoMatch() {
		MockServerWebExchange exchange = MockServerWebExchange.from(get(""));
		assertNull(this.chain.resolveResource(exchange, "invalid.css", this.locations).block(TIMEOUT));
	}

	@Test
	public void resolverUrlPath() {
		String expected = "/foo.css";
		String actual = this.chain.resolveUrlPath(expected, this.locations).block(TIMEOUT);

		assertEquals(expected, actual);
	}

	@Test
	public void resolverUrlPathFromCache() {
		String expected = "cached-imaginary.css";
		this.cache.put(CachingResourceResolver.RESOLVED_URL_PATH_CACHE_KEY_PREFIX + "imaginary.css", expected);
		String actual = this.chain.resolveUrlPath("imaginary.css", this.locations).block(TIMEOUT);

		assertEquals(expected, actual);
	}

	@Test
	public void resolverUrlPathNoMatch() {
		assertNull(this.chain.resolveUrlPath("invalid.css", this.locations).block(TIMEOUT));
	}

	@Test
	public void resolveResourceAcceptEncodingInCacheKey() throws IOException {

		String file = "bar.css";
		EncodedResourceResolverTests.createGzippedFile(file);

		// 1. Resolve plain resource

		MockServerWebExchange exchange = MockServerWebExchange.from(get(file));
		this.chain.resolveResource(exchange, file, this.locations).block(TIMEOUT);

		Resource actual = getFromResourceCache(exchange, file);
		assertEquals("bar.css", actual.getFile().getName());


		// 2. Resolve with Accept-Encoding

		exchange = MockServerWebExchange.from(get(file)
				.header("Accept-Encoding", "gzip ; a=b  , deflate ,  br  ; c=d "));
		this.chain.resolveResource(exchange, file, this.locations).block(TIMEOUT);

		actual = getFromResourceCache(exchange, file);
		assertEquals("bar.css.gz", actual.getFile().getName());

		// 3. Resolve with Accept-Encoding but no matching codings

		exchange = MockServerWebExchange.from(get(file).header("Accept-Encoding", "deflate"));
		this.chain.resolveResource(exchange, file, this.locations).block(TIMEOUT);

		actual = getFromResourceCache(exchange, file);
		assertEquals("bar.css", actual.getFile().getName());
	}

	@Test
	public void resolveResourceNoAcceptEncoding() throws IOException {
		String file = "bar.css";
		MockServerWebExchange exchange = MockServerWebExchange.from(get(file));
		this.chain.resolveResource(exchange, file, this.locations).block(TIMEOUT);

		Resource actual = getFromResourceCache(exchange, file);
		assertEquals("bar.css", actual.getFile().getName());
	}

	@Test  // CVE-2026-22741
	public void resolveResourceAcceptEncodingSubstringNotInCacheKey() throws IOException {

		String file = "bar.css";
		EncodedResourceResolverTests.createGzippedFile(file);

		// A coding that merely contains a supported coding must not contribute to the key

		MockServerWebExchange exchange = MockServerWebExchange.from(
				get(file).header("Accept-Encoding", "x-gzip, notbr, gzipx"));
		Resource expected = this.chain.resolveResource(exchange, file, this.locations).block(TIMEOUT);

		assertSame(expected, this.cache.get(resourceKey(file)).get());
		assertNull(this.cache.get(resourceKey(file + "+encoding=gzip")));
		assertNull(this.cache.get(resourceKey(file + "+encoding=br")));
		assertNull(this.cache.get(resourceKey(file + "+encoding=br,gzip")));
	}

	@Test  // CVE-2026-22741
	public void resolveResourceAcceptEncodingSubstringDoesNotPoisonCache() throws IOException {

		String file = "bar.css";
		EncodedResourceResolverTests.createGzippedFile(file);

		List<ResourceResolver> resolvers = new ArrayList<>();
		resolvers.add(new CachingResourceResolver(this.cache));
		resolvers.add(new EncodedResourceResolver());
		resolvers.add(new PathResourceResolver());
		ResourceResolverChain chain = new DefaultResourceResolverChain(resolvers);

		// 1. Attacker request: "x-gzip" is not an accepted coding, so no encoded variant

		MockServerWebExchange exchange = MockServerWebExchange.from(
				get(file).header("Accept-Encoding", "x-gzip"));
		Resource resolved = chain.resolveResource(exchange, file, this.locations).block(TIMEOUT);

		assertFalse(resolved instanceof HttpResource);

		// 2. The plain cache key must hold the plain resource, not the gzipped variant

		Resource cached = (Resource) this.cache.get(resourceKey(file)).get();
		assertFalse(cached instanceof HttpResource);
		assertSame(resolved, cached);

		// 3. A victim sending no Accept-Encoding still gets the unencoded resource

		exchange = MockServerWebExchange.from(get(file));
		resolved = chain.resolveResource(exchange, file, this.locations).block(TIMEOUT);

		assertFalse(resolved instanceof HttpResource);
	}

	@Test
	public void resolveResourceMatchingEncoding() {
		Resource resource = Mockito.mock(Resource.class);
		Resource gzipped = Mockito.mock(Resource.class);

		MockServerWebExchange exchange = MockServerWebExchange.from(get("bar.css"));
		this.cache.put(this.cachingResolver.computeKey(exchange, "bar.css", this.locations), resource);

		MockServerWebExchange gzipExchange = MockServerWebExchange.from(
				get("bar.css").header("Accept-Encoding", "gzip"));
		this.cache.put(this.cachingResolver.computeKey(gzipExchange, "bar.css", this.locations), gzipped);

		assertSame(resource, this.chain.resolveResource(exchange, "bar.css", this.locations).block(TIMEOUT));
		assertSame(gzipped, this.chain.resolveResource(gzipExchange, "bar.css", this.locations).block(TIMEOUT));
	}

	@Test  // CVE-2026-41841
	public void shareCacheBetweenResourceLocations() {
		MockServerWebExchange exchange = MockServerWebExchange.from(get("bar.css"));

		List<Resource> firstLocations = Collections.singletonList(
				new ClassPathResource("testalternatepath/", getClass()));
		Resource firstResource = this.chain.resolveResource(exchange, "bar.css", firstLocations).block(TIMEOUT);

		List<Resource> secondLocations = Collections.singletonList(
				new ClassPathResource("test/", getClass()));
		Resource secondResource = this.chain.resolveResource(exchange, "bar.css", secondLocations).block(TIMEOUT);

		assertNotNull(firstResource);
		assertNotNull(secondResource);
		assertNotSame(firstResource, secondResource);
		assertNotEquals(firstResource, secondResource);
	}

	private Resource getFromResourceCache(MockServerWebExchange exchange, String file) {
		String cacheKey = this.cachingResolver.computeKey(exchange, file, this.locations);
		return this.cache.get(cacheKey, Resource.class);
	}

	private String resourceKey(String key) {
		return this.cachingResolver.computeKey(null, "", this.locations) + key;
	}

}
