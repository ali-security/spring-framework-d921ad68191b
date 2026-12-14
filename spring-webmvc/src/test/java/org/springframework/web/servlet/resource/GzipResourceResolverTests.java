/*
 * Copyright 2002-2019 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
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
import java.util.Arrays;
import java.util.List;

import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import org.springframework.cache.Cache;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.mock.web.test.MockHttpServletRequest;

import static org.junit.Assert.*;

/**
 * Unit tests for the deprecated {@link GzipResourceResolver}, which shares the
 * {@literal "Accept-Encoding"} parsing of {@link EncodedResourceResolver}.
 */
@SuppressWarnings("deprecation")
public class GzipResourceResolverTests {

	private ResourceResolverChain resolver;

	private List<Resource> locations;


	@BeforeClass
	public static void createGzippedResources() throws IOException {
		EncodedResourceResolverTests.createGzippedFile("/js/foo.js");
	}


	@Before
	public void setup() {
		List<ResourceResolver> resolvers = new ArrayList<>();
		resolvers.add(new GzipResourceResolver());
		resolvers.add(new PathResourceResolver());
		this.resolver = new DefaultResourceResolverChain(resolvers);

		this.locations = new ArrayList<>();
		this.locations.add(new ClassPathResource("test/", getClass()));
	}


	@Test
	public void resolveGzipped() {
		String file = "js/foo.js";

		Resource actual = resolve(file, "gzip");

		assertEquals(getResource(file + ".gz").getDescription(), actual.getDescription());
		assertTrue(actual instanceof HttpResource);
	}

	@Test  // CVE-2026-22741
	public void resolveWithContentCodingAsSubstringIsNotAccepted() {
		String file = "js/foo.js";

		List<String> hostileHeaders = Arrays.asList(
				"notgzip", "gzipx", "x-gzip", "gzip-9", "\"gzip\"", "not-gzip;q=1", "xgzip");

		for (String header : hostileHeaders) {
			Resource actual = resolve(file, header);

			assertEquals("Accept-Encoding: " + header,
					getResource(file).getDescription(), actual.getDescription());
			assertFalse("Accept-Encoding: " + header, actual instanceof HttpResource);
		}
	}

	@Test  // CVE-2026-22741
	public void resolveGzippedWithQualityValuesAndMultipleCodings() {
		String file = "js/foo.js";

		List<String> acceptedHeaders = Arrays.asList(
				"gzip", "GZIP", "gzip;q=0.8", "deflate, gzip", "deflate, gzip;q=0.5 , identity");

		for (String header : acceptedHeaders) {
			Resource actual = resolve(file, header);

			assertEquals("Accept-Encoding: " + header,
					getResource(file + ".gz").getDescription(), actual.getDescription());
			assertTrue("Accept-Encoding: " + header, actual instanceof HttpResource);
		}
	}

	@Test  // CVE-2026-22741
	public void resolveWithContentCodingAsSubstringDoesNotPoisonCache() {
		String file = "js/foo.js";

		Cache cache = new ConcurrentMapCache("resourceCache");
		List<ResourceResolver> resolvers = new ArrayList<>();
		resolvers.add(new CachingResourceResolver(cache));
		resolvers.add(new GzipResourceResolver());
		resolvers.add(new PathResourceResolver());
		ResourceResolverChain chain = new DefaultResourceResolverChain(resolvers);

		// 1. Attacker sends a coding that merely contains "gzip"

		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", "x-gzip");
		Resource resolved = chain.resolveResource(request, file, this.locations);

		assertEquals(getResource(file).getDescription(), resolved.getDescription());
		assertFalse(resolved instanceof HttpResource);

		// 2. Victim sends no Accept-Encoding at all and must not get the gzipped variant

		request = new MockHttpServletRequest("GET", "/js/foo.js");
		resolved = chain.resolveResource(request, file, this.locations);

		assertEquals(getResource(file).getDescription(), resolved.getDescription());
		assertFalse(resolved instanceof HttpResource);
	}

	private Resource resolve(String file, String acceptEncoding) {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", acceptEncoding);
		return this.resolver.resolveResource(request, file, this.locations);
	}

	private Resource getResource(String filePath) {
		return new ClassPathResource("test/" + filePath, getClass());
	}

}
