<#-- Adapted from Keycloak 26.8.4, theme/keycloak.v2/login/login-update-password.ftl (Apache-2.0). Changed: the words. -->
<#import "template.ftl" as layout>
<#import "password-commons.ftl" as passwordCommons>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<#import "password-validation.ftl" as validator>
<@layout.registrationLayout step=(isAppInitiatedAction??)?then(0, 1) bodyClass="plain" displayMessage=(message?has_content && message.type != 'warning' && !messagesPerField.existsError('password','password-confirm')); section>
    <#if section = "header">
        ${msg("updatePasswordTitle")}
    <#elseif section = "form">
        <p class="lead"><#if passwordPolicies.length??>${msg("passwordLead", passwordPolicies.length?c)}</#if> ${msg("passwordAdvice")}</p>
        <form id="kc-passwd-update-form" class="${properties.kcFormClass!}" onsubmit="login.disabled = true; return true;" action="${url.loginAction}" method="post" novalidate="novalidate">
            <@field.password name="password-new" label=msg("passwordNew") fieldName="password" autocomplete="new-password" autofocus=true />
            <@field.password name="password-confirm" label=msg("passwordConfirm") autocomplete="new-password" />
            <#if isAppInitiatedAction??><@passwordCommons.logoutOtherSessions/></#if>
            <@buttons.button id="kc-submit" name="login" label="savePassword"/>
            <#if isAppInitiatedAction??><button type="submit" class="quiet" id="kc-cancel" name="cancel-aia" value="true">${msg("doCancel")}</button></#if>
        </form>
        <#if passwordPolicies.length??>
        <script type="module">
            <#outputformat "JavaScript">
            // One mark for each character that is needed. It says nothing about how good the password is.
            const wanted = ${passwordPolicies.length?c}, field = document.getElementById("password-new"), art = "http://www.w3.org/2000/svg";
            const row = document.createElement("div"), marks = document.createElementNS(art, "svg"), words = document.createElement("span");
            row.className = "enough";
            marks.setAttribute("viewBox", "0 0 " + (wanted * 7 - 3) + " 6");
            marks.setAttribute("aria-hidden", "true");
            for (let n = 0; n < wanted; n++) {
                const mark = marks.appendChild(document.createElementNS(art, "rect"));
                for (const [name, value] of Object.entries({ x: n * 7, width: 4, height: 6, rx: 2 })) mark.setAttribute(name, value);
            }
            words.setAttribute("role", "status");
            row.append(marks, words);
            field.closest(".field").append(row);
            const count = () => {
                const now = [...field.value].length;
                [...marks.children].forEach((mark, n) => mark.classList.toggle("there", n < now));
                row.classList.toggle("done", now >= wanted);
                const text = now >= wanted ? ${msg("passwordEnough")?c} : "";
                if (words.textContent !== text) words.textContent = text;
            };
            field.addEventListener("input", count);
            count();
            </#outputformat>
        </script>
        </#if>
        <@validator.templates/>
        <@validator.script field="password-new"/>
    </#if>
</@layout.registrationLayout>
