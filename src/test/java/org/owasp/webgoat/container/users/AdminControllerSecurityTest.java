/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.WebGoat;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Negative security tests for {@code POST /service/admin/users/{username}/reset-password}.
 *
 * <p>Unlike {@link AdminControllerTest}, these tests run with the real Spring Security filter chain
 * ({@code WebSecurityConfig}) so that authentication and authorization are actually enforced. Each
 * test checks that the endpoint <em>rejects</em> a request it must not accept:
 *
 * <ul>
 *   <li>Authorization: a regular user cannot reset another user's password.
 *   <li>Authentication: a request without a session is rejected.
 *   <li>Input validation: a username outside {@code [a-z0-9-]{1,45}} is rejected with 400.
 *   <li>Error handling: an internal failure does not leak its details in the response.
 * </ul>
 */
@SpringBootTest(classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminControllerSecurityTest {

  private static final String RESET_URL = "/service/admin/users/{username}/reset-password";

  @Autowired private WebApplicationContext wac;
  @MockitoSpyBean private UserService userService;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  private MockMvc mockMvc;

  @BeforeEach
  void setUp() {
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
  }

  /** Authorization: only WEBGOAT_ADMIN may reset passwords; a WEBGOAT_USER gets 403. */
  @Test
  void regularUserCannotResetPasswords() throws Exception {
    mockMvc
        .perform(
            post(RESET_URL, "webgoat-admin")
                .with(user("webgoat-user").authorities(() -> WebGoatUser.ROLE_USER)))
        .andExpect(status().isForbidden());

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Authentication: without a session the request is rejected (401 for AJAX requests). */
  @Test
  void requestWithoutSessionIsRejected() throws Exception {
    mockMvc
        .perform(post(RESET_URL, "webgoat-user").header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Input validation: usernames outside the registration charset are rejected with 400. */
  @ParameterizedTest
  @ValueSource(strings = {"<script>", "admin'--", "WEBGOAT-ADMIN", "a b"})
  void invalidUsernameIsRejected(String username) throws Exception {
    mockMvc
        .perform(post(RESET_URL, username).with(user("webgoat-admin").authorities(() -> WebGoatUser.ROLE_ADMIN)))
        .andExpect(status().isBadRequest());

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Error handling: an unexpected failure must not expose the exception or its message. */
  @Test
  void internalErrorDoesNotLeakDetails() throws Exception {
    doThrow(new IllegalStateException("JDBC failure: table CONTAINER.WEB_GOAT_USER is locked"))
        .when(userService)
        .resetPassword(eq("broken-user"), anyString());

    mockMvc
        .perform(
            post(RESET_URL, "broken-user")
                .with(user("webgoat-admin").authorities(() -> WebGoatUser.ROLE_ADMIN)))
        .andExpect(status().isNotFound())
        .andExpect(content().string(not(containsString("JDBC"))))
        .andExpect(content().string(not(containsString("IllegalStateException"))));
  }
}
