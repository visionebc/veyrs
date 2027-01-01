---
title: Outbound proxy
purpose: The way out to the Internet, if your network allows it only through a proxy.
version: current
status: Verified
---

# Outbound proxy

> **Where to find it:** Settings › Platform › Outbound proxy
>
> **Who can use it:** the administrators of the main organization.

![The proxy form with example values](img/admin-proxy.webp)

1. **Connect out through a proxy.** Switch the proxy on.
2. **Proxy address.** Where the proxy is.
3. **Reach these directly, without the proxy.** Your own systems that need no proxy.
4. **Always reach private…** Addresses of your own network stay direct. Leave this ticked.
5. **Test before saving.** Try the values first.

## What it is for

A **proxy** is a computer between your network and the Internet. In some companies every connection has to go through it. If VEYRS reaches the Internet without help, you do not need this screen. **Direct connection** at the top then is the right state.

## Set the proxy

1. Ask the person who runs your network for the address. It looks like `http://proxy.example.com:8080`.
2. Tick **Connect out through a proxy**.
3. Type the **Proxy address**.
4. Fill **User name (optional)** and **Password (optional)** only if the proxy asks for them.
5. In **Reach these directly, without the proxy**, write your own systems, one on each line.
6. Click **Test before saving**. The answer should be **Reachable**.
7. Click **Save**. The change works after about 30 seconds, without a restart.

## Test one address

1. Go to **Test**.
2. Type an address, for example one from [Network access](admin-network.md).
3. Click **Test**. Read the result and the **Route**. The route says if the proxy was used.

## What the words mean

| Word | Meaning |
|---|---|
| **Direct connection** | No proxy is in use |
| **Reachable** | The address answered |
| **Not reachable** | No answer. The text beside it gives the reason |
| **Route** | The way of the connection: through the proxy or direct |

## If something does not look right

| You see | Do this |
|---|---|
| **Not reachable** | Check the address and the port of the proxy. Ask if the proxy allows this address |
| The proxy asks for a password | Fill the user name and the password |
| A certificate error | The proxy opens the traffic to check it. Import its certificate authority in [Trust store](admin-truststore.md) |
| One of your own systems stops answering | Write its name in **Reach these directly, without the proxy** |
