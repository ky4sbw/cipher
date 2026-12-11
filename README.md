# Cipher

A developer artifact.

I wrote this sometime in 2014, iirc.  My client decided it was time
to retire clear-text http resources and engaged Layer7 (CA/Broadcom)
to install and configure its appliance gateway.  I identified all
published resources and their URLs (some were forgotten) as part of
this effort.

The consumers of the company's API could download a developer kit (a
java library) and build client apps to interact with the resources.
Enigma.java is an up-close clinic on how to use PKIX/X509 such that
they meet the Layer7 SSL/TLS correctly.  This class was included as
an artifact in the API developer kit.  Additionally it was a great
education for yours truly.

The class is coupled to Java6 or 7 and to two specific bouncycastle
libs.  It does not run any longer but could be tuned-up to do so (I
might have hacked on this years later to get it to compile or something
but it was too hard-wired to some sun non-public resources so I dropped
it).  I've chosen to publish it 'as is' because it still works as a
source of knowledge.  Currently people will use 'artificial' means to
create such code but this still stands as a good narrative.

Copyright (c) 2026 Geoffrey Milton. All rights reserved.
