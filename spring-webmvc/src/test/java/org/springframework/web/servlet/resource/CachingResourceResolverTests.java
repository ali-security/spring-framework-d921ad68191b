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

package org.springframework.web.servlet.resource;

import java.io.IOException;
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
import org.springframework.mock.web.test.MockHttpServletRequest;

import static org.junit.Assert.*;

/**
 * Unit tests for
 * {@link org.springframework.web.servlet.resource.CachingResourceResolver}.
 *
 * @author Rossen Stoyanchev
 */
public class CachingResourceResolverTests {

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
		Resource actual = this.chain.resolveResource(null, "bar.css", this.locations);

		assertNotSame(expected, actual);
		assertEquals(expected, actual);
	}

	@Test
	public void resolveResourceInternalFromCache() {
		Resource expected = Mockito.mock(Resource.class);
		this.cache.put(this.cachingResolver.computeKey(null, "bar.css", this.locations), expected);
		Resource actual = this.chain.resolveResource(null, "bar.css", this.locations);

		assertSame(expected, actual);
	}

	@Test
	public void resolveResourceInternalNoMatch() {
		assertNull(this.chain.resolveResource(null, "invalid.css", this.locations));
	}

	@Test
	public void resolverUrlPath() {
		String expected = "/foo.css";
		String actual = this.chain.resolveUrlPath(expected, this.locations);

		assertEquals(expected, actual);
	}

	@Test
	public void resolverUrlPathFromCache() {
		String expected = "cached-imaginary.css";
		this.cache.put(CachingResourceResolver.RESOLVED_URL_PATH_CACHE_KEY_PREFIX + "imaginary.css", expected);
		String actual = this.chain.resolveUrlPath("imaginary.css", this.locations);

		assertEquals(expected, actual);
	}

	@Test
	public void resolverUrlPathNoMatch() {
		assertNull(this.chain.resolveUrlPath("invalid.css", this.locations));
	}

	@Test
	public void resolveResourceAcceptEncodingInCacheKey() throws IOException {

		String file = "bar.css";
		EncodedResourceResolverTests.createGzippedFile(file);

		// 1. Resolve plain resource

		MockHttpServletRequest request = new MockHttpServletRequest("GET", file);
		this.chain.resolveResource(request, file, this.locations);

		Resource actual = getFromResourceCache(request, file);
		assertEquals("bar.css", actual.getFile().getName());

		// 2. Resolve with Accept-Encoding

		request = new MockHttpServletRequest("GET", file);
		request.addHeader("Accept-Encoding",  "gzip ; a=b  , deflate ,  br  ; c=d ");
		this.chain.resolveResource(request, file, this.locations);

		actual = getFromResourceCache(request, file);
		assertEquals("bar.css.gz", actual.getFile().getName());

		// 3. Resolve with Accept-Encoding but no matching codings

		request = new MockHttpServletRequest("GET", file);
		request.addHeader("Accept-Encoding", "deflate");
		this.chain.resolveResource(request, file, this.locations);

		actual = getFromResourceCache(request, file);
		assertEquals("bar.css", actual.getFile().getName());
	}

	@Test
	public void resolveResourceNoAcceptEncoding() throws IOException {
		String file = "bar.css";
		MockHttpServletRequest request = new MockHttpServletRequest("GET", file);
		this.chain.resolveResource(request, file, this.locations);

		Resource actual = getFromResourceCache(request, file);
		assertEquals("bar.css", actual.getFile().getName());
	}

	@Test  // CVE-2026-22741
	public void resolveResourceAcceptEncodingSubstringNotInCacheKey() throws IOException {

		String file = "bar.css";
		EncodedResourceResolverTests.createGzippedFile(file);

		// A coding that merely contains a supported coding must not contribute to the key

		MockHttpServletRequest request = new MockHttpServletRequest("GET", file);
		request.addHeader("Accept-Encoding", "x-gzip, notbr, gzipx");
		Resource expected = this.chain.resolveResource(request, file, this.locations);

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

		MockHttpServletRequest request = new MockHttpServletRequest("GET", file);
		request.addHeader("Accept-Encoding", "x-gzip");
		Resource resolved = chain.resolveResource(request, file, this.locations);

		assertFalse(resolved instanceof HttpResource);

		// 2. The plain cache key must hold the plain resource, not the gzipped variant

		Resource cached = (Resource) this.cache.get(resourceKey(file)).get();
		assertFalse(cached instanceof HttpResource);
		assertSame(resolved, cached);

		// 3. A victim sending no Accept-Encoding still gets the unencoded resource

		request = new MockHttpServletRequest("GET", file);
		resolved = chain.resolveResource(request, file, this.locations);

		assertFalse(resolved instanceof HttpResource);
	}

	@Test
	public void resolveResourceMatchingEncoding() {
		Resource resource = Mockito.mock(Resource.class);
		Resource gzipped = Mockito.mock(Resource.class);

		MockHttpServletRequest request = new MockHttpServletRequest("GET", "bar.css");
		this.cache.put(this.cachingResolver.computeKey(request, "bar.css", this.locations), resource);

		MockHttpServletRequest gzipRequest = new MockHttpServletRequest("GET", "bar.css");
		gzipRequest.addHeader("Accept-Encoding", "gzip");
		this.cache.put(this.cachingResolver.computeKey(gzipRequest, "bar.css", this.locations), gzipped);

		assertSame(resource, this.chain.resolveResource(request, "bar.css", this.locations));
		assertSame(gzipped, this.chain.resolveResource(gzipRequest, "bar.css", this.locations));
	}

	@Test  // CVE-2026-41841
	public void shareCacheBetweenResourceLocations() {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "bar.css");

		List<Resource> firstLocations = Collections.singletonList(
				new ClassPathResource("testalternatepath/", getClass()));
		Resource firstResource = this.chain.resolveResource(request, "bar.css", firstLocations);

		List<Resource> secondLocations = Collections.singletonList(
				new ClassPathResource("test/", getClass()));
		Resource secondResource = this.chain.resolveResource(request, "bar.css", secondLocations);

		assertNotNull(firstResource);
		assertNotNull(secondResource);
		assertNotSame(firstResource, secondResource);
		assertNotEquals(firstResource, secondResource);
	}

	private Resource getFromResourceCache(MockHttpServletRequest request, String file) {
		String cacheKey = this.cachingResolver.computeKey(request, file, this.locations);
		return this.cache.get(cacheKey, Resource.class);
	}

	private String resourceKey(String key) {
		return this.cachingResolver.computeKey(null, "", this.locations) + key;
	}

}
