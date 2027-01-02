// SPDX-License-Identifier: Apache-2.0
// GoreeCloud Identity extension. No change to protocol clients outside this policy.
package org.keycloak.protocol.oidc;

import org.keycloak.models.ClientModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;

/** A grant is local to exactly one client. Group and composite roles do not opt a person in. */
public final class PersonAccess {
    /** What a person without the app sees, if the theme has this page. */
    static final String PAGE = "no-app.ftl";

    private PersonAccess() {}

    public static boolean allowed(ClientModel client, UserModel user) {
        if (client == null || user == null) return false;
        String policy = client.getAttribute("goreecloud.person-access");
        if (policy == null) return true;
        if (!"explicit-v1".equals(policy)) return false;
        RoleModel role = client.getRole("identityUse");
        return role != null && user.hasDirectRole(role);
    }
}
