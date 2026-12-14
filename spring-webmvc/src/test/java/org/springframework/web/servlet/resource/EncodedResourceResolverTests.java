/*
 * Copyright 2002-2019 the original author or authors.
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

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.zip.GZIPOutputStream;

import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import org.springframework.cache.Cache;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.lang.Nullable;
import org.springframework.mock.web.test.MockHttpServletRequest;
import org.springframework.util.FileCopyUtils;

import static org.junit.Assert.*;

/**
 * Unit tests for {@link EncodedResourceResolver}.
 *
 * @author Jeremy Grelle
 * @author Rossen Stoyanchev
 */
public class EncodedResourceResolverTests {

	private ResourceResolverChain resolver;

	private List<Resource> locations;

	private Cache cache;


	@BeforeClass
	public static void createGzippedResources() throws IOException {
		createGzippedFile("/js/foo.js");
		createGzippedFile("foo.css");
	}

	static void createGzippedFile(String filePath) throws IOException {
		Resource location = new ClassPathResource("test/", EncodedResourceResolverTests.class);
		Resource resource = new FileSystemResource(location.createRelative(filePath).getFile());

		Path gzFilePath = Paths.get(resource.getFile().getAbsolutePath() + ".gz");
		Files.deleteIfExists(gzFilePath);

		File gzFile = Files.createFile(gzFilePath).toFile();
		GZIPOutputStream out = new GZIPOutputStream(new FileOutputStream(gzFile));
		FileCopyUtils.copy(resource.getInputStream(), out);
		gzFile.deleteOnExit();
	}

	/**
	 * Create a ".br" variant next to the given file. The content is not
	 * actually Brotli-compressed, since resolution only checks for existence.
	 */
	static void createBrFile(String filePath) throws IOException {
		Resource location = new ClassPathResource("test/", EncodedResourceResolverTests.class);
		Resource resource = new FileSystemResource(location.createRelative(filePath).getFile());

		Path brFilePath = Paths.get(resource.getFile().getAbsolutePath() + ".br");
		Files.deleteIfExists(brFilePath);

		File brFile = Files.createFile(brFilePath).toFile();
		FileCopyUtils.copy(resource.getInputStream(), new FileOutputStream(brFile));
		brFile.deleteOnExit();
	}


	@Before
	public void setup() {
		this.cache = new ConcurrentMapCache("resourceCache");

		VersionResourceResolver versionResolver = new VersionResourceResolver();
		versionResolver.setStrategyMap(Collections.singletonMap("/**", new ContentVersionStrategy()));

		List<ResourceResolver> resolvers = new ArrayList<>();
		resolvers.add(new CachingResourceResolver(this.cache));
		resolvers.add(new EncodedResourceResolver());
		resolvers.add(versionResolver);
		resolvers.add(new PathResourceResolver());
		this.resolver = new DefaultResourceResolverChain(resolvers);

		this.locations = new ArrayList<>();
		this.locations.add(new ClassPathResource("test/", getClass()));
		this.locations.add(new ClassPathResource("testalternatepath/", getClass()));
	}


	@Test
	public void resolveGzipped() {
		String file = "js/foo.js";
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.addHeader("Accept-Encoding", "gzip");
		Resource actual = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(getResource(file + ".gz").getDescription(), actual.getDescription());
		assertEquals(getResource(file).getFilename(), actual.getFilename());

		assertTrue(actual instanceof HttpResource);
		HttpHeaders headers = ((HttpResource) actual).getResponseHeaders();
		assertEquals("gzip", headers.getFirst(HttpHeaders.CONTENT_ENCODING));
		assertEquals("Accept-Encoding", headers.getFirst(HttpHeaders.VARY));
	}

	@Test
	public void resolveGzippedWithVersion() {
		String file = "foo-e36d2e05253c6c7085a91522ce43a0b4.css";
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.addHeader("Accept-Encoding", "gzip");
		Resource resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(getResource("foo.css.gz").getDescription(), resolved.getDescription());
		assertEquals(getResource("foo.css").getFilename(), resolved.getFilename());
		assertTrue(resolved instanceof HttpResource);
	}

	@Test
	public void resolveFromCacheWithEncodingVariants() {
		// 1. Resolve, and cache .gz variant
		String file = "js/foo.js";
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", "gzip");
		Resource resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(getResource(file + ".gz").getDescription(), resolved.getDescription());
		assertEquals(getResource(file).getFilename(), resolved.getFilename());
		assertTrue(resolved instanceof HttpResource);

		// 2. Resolve unencoded resource
		request = new MockHttpServletRequest("GET", "/js/foo.js");
		resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(getResource(file).getDescription(), resolved.getDescription());
		assertEquals(getResource(file).getFilename(), resolved.getFilename());
		assertFalse(resolved instanceof HttpResource);
	}

	@Test  // CVE-2026-22741
	public void resolveWithContentCodingAsSubstringIsNotAccepted() {
		String file = "js/foo.js";

		List<String> hostileHeaders = Arrays.asList(
				"notgzip", "gzipx", "x-gzip", "gzip-9", "\"gzip\"", "not-gzip;q=1",
				"brotli", "abr", "br-fake", "xbr", "gzipbr");

		for (String header : hostileHeaders) {
			MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
			request.addHeader("Accept-Encoding", header);

			Resource actual = encodingChain().resolveResource(request, file, this.locations);

			assertEquals("Accept-Encoding: " + header,
					getResource(file).getDescription(), actual.getDescription());
			assertFalse("Accept-Encoding: " + header, actual instanceof HttpResource);
		}
	}

	@Test  // CVE-2026-22741
	public void resolveWithBrContentCodingAsSubstringIsNotAccepted() throws IOException {
		String file = "js/bar.js";
		createBrFile(file);

		// The "br" variant exists and is served for an exact "br" coding

		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/bar.js");
		request.addHeader("Accept-Encoding", "br");
		Resource actual = encodingChain().resolveResource(request, file, this.locations);

		assertEquals(getResource(file + ".br").getDescription(), actual.getDescription());
		assertTrue(actual instanceof HttpResource);

		// Codings that merely contain "br" must not select it

		List<String> hostileHeaders = Arrays.asList("brotli", "abr", "br-fake", "xbr", "notbr", "\"br\"");

		for (String header : hostileHeaders) {
			request = new MockHttpServletRequest("GET", "/js/bar.js");
			request.addHeader("Accept-Encoding", header);

			actual = encodingChain().resolveResource(request, file, this.locations);

			assertEquals("Accept-Encoding: " + header,
					getResource(file).getDescription(), actual.getDescription());
			assertFalse("Accept-Encoding: " + header, actual instanceof HttpResource);
		}
	}

	@Test  // CVE-2026-22741
	public void resolveWithContentCodingAsSubstringDoesNotPoisonCache() {
		String file = "js/foo.js";

		// 1. Attacker sends a coding that merely contains a supported coding

		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", "x-gzip");
		Resource resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(getResource(file).getDescription(), resolved.getDescription());
		assertFalse(resolved instanceof HttpResource);

		// 2. Victim sends no Accept-Encoding at all and must not get the encoded variant

		request = new MockHttpServletRequest("GET", "/js/foo.js");
		resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(getResource(file).getDescription(), resolved.getDescription());
		assertFalse(resolved instanceof HttpResource);
	}

	@Test  // CVE-2026-22741
	public void resolveGzippedWithQualityValuesAndMultipleCodings() {
		String file = "js/foo.js";

		List<String> acceptedHeaders = Arrays.asList(
				"gzip", "GZIP", "gzip;q=0.8", "deflate, gzip", "deflate, gzip;q=0.5 , identity",
				" gzip ; a=b ", "br;q=0.1, gzip;q=0.9");

		for (String header : acceptedHeaders) {
			MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
			request.addHeader("Accept-Encoding", header);

			Resource actual = encodingChain().resolveResource(request, file, this.locations);

			assertEquals("Accept-Encoding: " + header,
					getResource(file + ".gz").getDescription(), actual.getDescription());
			assertTrue("Accept-Encoding: " + header, actual instanceof HttpResource);
		}
	}

	@Test  // CVE-2026-22741
	public void parseAcceptEncoding() {
		assertTrue(parseAcceptEncoding(null).isEmpty());
		assertTrue(parseAcceptEncoding("").isEmpty());
		assertTrue(parseAcceptEncoding("   ").isEmpty());
		assertEquals(Collections.singletonList("gzip"), parseAcceptEncoding("gzip"));
		assertEquals(Collections.singletonList("gzip"), parseAcceptEncoding("GZIP"));
		assertEquals(Collections.singletonList("gzip"), parseAcceptEncoding("gzip;q=0.8"));
		assertEquals(Arrays.asList("gzip", "deflate", "br"),
				parseAcceptEncoding(" gzip ; a=b  , deflate ,  br  ; c=d "));
		assertEquals(Collections.singletonList("x-gzip"), parseAcceptEncoding("x-gzip"));
		assertEquals(Arrays.asList("notgzip", "brotli"), parseAcceptEncoding("notgzip, brotli"));
	}

	@Test  // SPR-13149
	public void resolveWithNullRequest() {
		String file = "js/foo.js";
		Resource resolved = this.resolver.resolveResource(null, file, this.locations);

		assertEquals(getResource(file).getDescription(), resolved.getDescription());
		assertEquals(getResource(file).getFilename(), resolved.getFilename());
	}

	private static List<String> parseAcceptEncoding(@Nullable String header) {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/");
		if (header != null) {
			request.addHeader("Accept-Encoding", header);
		}
		return EncodedResourceResolver.parseAcceptEncoding(request);
	}

	private ResourceResolverChain encodingChain() {
		List<ResourceResolver> resolvers = new ArrayList<>();
		resolvers.add(new EncodedResourceResolver());
		resolvers.add(new PathResourceResolver());
		return new DefaultResourceResolverChain(resolvers);
	}

	private Resource getResource(String filePath) {
		return new ClassPathResource("test/" + filePath, getClass());
	}

}
