# Test-only OpenLDAP image with a fixed user baked in.
#
# Extends osixia/openldap (the only digest-pinned OpenLDAP image
# available on Docker Hub at the time of writing) and seeds the
# directory with the contents of `seed.ldif` from this directory.
#
# The parent image adds every `*.ldif` of `ldif/data/custom/` to the
# database the first time it boots with an empty one, in the order of the
# number each name starts with; 95 puts the user after the organization
# (00) it hangs from.
FROM docker.io/osixia/openldap@sha256:b804ae8b3f3e50be7315916e929ad7b21897a2f7eb3a482096967f509c61d264

COPY seed.ldif /container/services/openldap-bootstrap/assets/ldif/data/custom/95-seed.ldif
