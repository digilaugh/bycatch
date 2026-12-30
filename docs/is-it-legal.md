# Is it legal to run this?

This is a summary written by a developer, not legal advice. Laws differ by country
and change. If you are doing something bigger than a lab on your own machine, ask
someone qualified.

The short version:

- Run it on hardware you own or are authorized to use.
- Do not retaliate. Logging is defence; touching back is a crime.
- Treat what you capture as personal data: keep it private, keep it short-lived.

## Who owns the box matters more than what the tool does

A honeypot records connections to a service. That is ordinary server logging, and
it is legal on infrastructure you own or rent, in most jurisdictions. The same
activity on a network you do not own, without permission, is where people get into
trouble.

- **Your own machine, your own VPS, your own Pi:** fine almost everywhere. You are
  the operator of the service and a party to the connection.
- **School, university, employer, a friend's wifi:** ask first, in writing if you
  can. Network administrators treat unexpected listeners as an incident.
- **Cloud providers:** most allow it, some ban "honeypot" traffic in their
  acceptable use policy. Check the terms of the account you are using.

## Entrapment does not apply to you

People worry that a honeypot "baits" someone into a crime. Entrapment is a
law-enforcement defence: it is about police inducing a person who would not
otherwise have committed an offence. A private operator running a decoy on their
own system is not the state, and a scanner that connects to an open port on its own
was not induced to do anything. This is the standard reading in the US and the EU,
and it is why honeypots are legal research tools.

## Don't hack back

This is the part that actually gets people prosecuted. You may log an address. You
may block it. You may not:

- scan it back,
- try the credentials it used on its own services,
- log into it,
- send it a payload,
- "teach it a lesson" of any kind.

In the US that is the Computer Fraud and Abuse Act (18 U.S.C. 1030). In the UK it is
the Computer Misuse Act 1990. In Morocco, unauthorized access to a computer system
is an offence under Law 07-03 on cybercrime. Logging is on the safe side of that
line; everything else is on the wrong side of it.

## The log is personal data

An IP address that can be linked to a person is personal data in the EU and in a
growing number of other places.

- **EU / EEA:** GDPR. IP addresses are personal data (CJEU, *Breyer*, C-582/14).
  Running a honeypot for security is usually covered by legitimate interest,
  Article 6(1)(f), which means you should be able to say why you collect it, keep
  only what you need, and delete it when the reason is gone.
- **UK:** UK GDPR plus the Computer Misuse Act 1990. Same practical rules.
- **Morocco:** Law 09-08 on the protection of personal data, supervised by the CNDP.
  Processing must have a declared purpose and the data must be proportionate. A lab
  on your own laptop is one thing; a long-running sensor collecting thousands of
  addresses is a processing activity you should be able to justify.
- **Everywhere else:** assume there is an equivalent. "It was only an IP" is not a
  defence in most of them.

In practice, for a student lab, that means:

- keep the log on your own machine, mode `0600`, not in a public repo,
- do not publish other people's credentials or addresses in a blog post,
- delete logs you no longer need instead of hoarding them,
- if you publish research, aggregate and anonymize.

## Credentials you capture

The passwords in your log belong to whoever typed them, and many of them are real
passwords on other services. Do not reuse them, do not test them anywhere, do not
paste them into a chat, and do not publish them. Treat them as radioactive: read
them, count them, then delete the log.

## Running it exposed

Exposing a honeypot on the open internet is legal in most places and is how people
collect interesting data. It also:

- may break your ISP's terms of service for a home connection,
- attracts traffic to your real network if you do not isolate the box,
- makes you responsible for whatever the bait logs.

Isolate first: a cheap VPS, or a spare machine on its own VLAN with no route to
anything you care about. Then expose it. Not the other way around.

## If in doubt

Keep it on 127.0.0.1, which is what bycatch does by default, and learn the same
things from the traffic you generate yourself. That is a complete, legal, useful
exercise.
