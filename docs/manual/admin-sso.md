---
title: Single sign-on
purpose: One sign-in for all the programs of your company, VEYRS included.
version: current
status: Verified
---

# Single sign-on

> **Where to find it:** Settings › Access › Single sign-on
>
> **Who can use it:** *Organization Administrator*.

![The form for single sign-on with example values](img/admin-sso.webp)

1. **Issuer URL.** The address of your sign-in service.
2. **Client ID.** The name that VEYRS has in that service.
3. **Redirect URI.** The address where people come back after the sign-in. Copy it into the service.
4. **Group → role slug.** Which group gets which role.
5. **Save and turn on.** Keep the values and show the new button on the sign-in page.
6. **Check the provider.** Ask the service if it answers.

## What it is for

With **single sign-on** (SSO) people sign in once, on the page of your company. After that they open VEYRS with one click. The service that checks them is called the **provider**. VEYRS never sees that password.

## Connect your provider

1. Open the administration of your provider and add VEYRS as a new application. The type is *OpenID Connect*.
2. Copy the **Redirect URI** from this screen into the provider.
3. Copy the **Issuer URL**, the **Client ID** and the **Client secret** from the provider into this screen.
4. In **Group → role slug**, write the group and the short name of the role. You find the short names in [Roles](admin-roles.md).
5. Click **Save and turn on**.
6. Click **Check the provider**. It tests the saved values.
7. Open a private window of your browser and try the new button.

> [!WARNING]
> Stay signed in with your own window until the new button works. Then you can click **Turn off** if something is wrong.

> [!NOTE]
> VEYRS finds a person by the e-mail address. It must be the same in the provider and in [Users](admin-users.md). The administrators of the whole installation keep using their VEYRS password.

## What the settings mean

| Setting | Meaning |
|---|---|
| **Client secret** | The password of VEYRS at the provider. Nobody can read it here after you save |
| **Scopes** | What VEYRS asks the provider to tell about the person |
| **Groups claim** | The name of the field where the provider sends the groups |
| **Button label** | The text of the button on the sign-in page |

## If something does not look right

| You see | Do this |
|---|---|
| **Check the provider** fails | Check the **Issuer URL**. If the certificate is the problem, see [Trust store](admin-truststore.md) |
| The provider says that the address is not allowed | Copy the **Redirect URI** again. Every character counts |
| A person comes back and is refused | The person has no account with this e-mail. Create it in [Users](admin-users.md) |
| A person enters with too few rights | Check the group in **Group → role slug** |
