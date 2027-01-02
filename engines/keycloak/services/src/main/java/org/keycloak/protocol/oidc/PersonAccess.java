// SPDX-License-Identifier: Apache-2.0
// GoreeCloud Identity extension. No change to protocol clients outside this policy.
package org.keycloak.protocol.oidc;

import org.keycloak.common.util.Time;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.managers.UserSessionManager;

/** A grant is local to exactly one client. Group and composite roles do not opt a person in. */
public final class PersonAccess {
    /** What a person without the app sees, if the theme has this page. */
    static final String PAGE = "no-app.ftl";

    /**
     * Until when somebody has an app: "CLIENT END BEGIN", in seconds, one value for each client. Only an
     * administrator may write this attribute. It can only take away: without the role there is no access at all.
     */
    static final String ENDS = "access-ends";

    private PersonAccess() {}

    /** When this person's time with this client ends. Nothing: it has no end. What cannot be read has ended. */
    static Long end(ClientModel client, UserModel user) {
        String mine = client.getClientId() + " ";
        return user.getAttributeStream(ENDS).filter(one -> one != null && one.startsWith(mine))
                .map(PersonAccess::seconds).min(Long::compare).orElse(null);
    }

    private static long seconds(String entry) {
        try {
            return Long.parseLong(entry.split(" ")[1]);
        } catch (NumberFormatException | IndexOutOfBoundsException e) {
            return 0;
        }
    }

    static boolean over(ClientModel client, UserModel user) {
        Long end = end(client, user);
        return end != null && end <= Time.currentTime();
    }

    /** Ends one person's sessions, online and lasting, of one client. Every other client stays signed in. */
    public static void signOut(KeycloakSession session, RealmModel realm, UserModel user, ClientModel client) {
        AuthenticationManager.backchannelLogoutUserFromClient(session, realm, user, client,
                session.getContext().getUri(), session.getContext().getRequestHeaders());
        new UserSessionManager(session).revokeOfflineToken(user, client);
    }

    public static boolean allowed(ClientModel client, UserModel user) {
        if (client == null || user == null || over(client, user)) return false;
        String policy = client.getAttribute("goreecloud.person-access");
        if (policy == null) return true;
        if (!"explicit-v1".equals(policy)) return false;
        RoleModel role = client.getRole("identityUse");
        return role != null && user.hasDirectRole(role);
    }
}
