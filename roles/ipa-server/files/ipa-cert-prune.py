#!/usr/bin/python3

import datetime
from logging import basicConfig, getLogger
import os
import ssl
import sys

from cryptography import x509
import dbus
import ldap3
import ipalib

logger = getLogger("ipa-cert-prune")


def main(argv):
    ldap3.utils.log.set_library_log_detail_level(
        int(os.environ.get("IPA_CERT_PRUNE_LDAP_LOG_LEVEL", "0"))
    )

    excluded = ldap3.get_config_parameter("ATTRIBUTES_EXCLUDED_FROM_OBJECT_DEF").copy()
    excluded.append(
        # hosts do not have ipaKrbPrincipal object class
        "krbCanonicalName"
    )
    ldap3.set_config_parameter("ATTRIBUTES_EXCLUDED_FROM_OBJECT_DEF", excluded)

    # Make decision on whether to skip run if RTC not synchronized before
    # checking any expiry dates.
    rtc_synchronized = is_rtc_synchronized()

    server = ldap3.Server(
        os.environ["IPA_CERT_PRUNE_LDAP_URL"],
        connect_timeout=6,
        tls=ldap3.Tls(validate=ssl.CERT_REQUIRED),
    )

    logger.debug("Connecting to %r", server)
    conn = ldap3.Connection(
        server,
        auto_bind=True,
        authentication=ldap3.SASL,
        sasl_mechanism=ldap3.EXTERNAL,
        client_strategy=ldap3.SYNC,
    )

    pkiuser_def = ldap3.ObjectDef(
        ["pkiUser", "krbPrincipal"],
        conn,
    )

    cutoff_days = int(os.environ.get("IPA_CERT_PRUNE_CUTOFF_DAYS", "90"))
    datum_now = datetime.datetime.now(datetime.UTC)
    datum_prune = datum_now - datetime.timedelta(days=cutoff_days)
    logger.info(
        "Prune certificates that expired > %r days ago (%s)",
        cutoff_days,
        datum_prune.isoformat(),
    )

    ipalib.api.bootstrap()
    pkiuser_basedn = ipalib.api.env.container_accounts + ipalib.api.env.basedn

    pkiuser_reader = ldap3.Reader(
        conn,
        pkiuser_def,
        base=str(pkiuser_basedn),
        query="(userCertificate=*)",
        attributes=["userCertificate", "krbCanonicalName", "krbPrincipalName"],
    )
    pkiuser_reader.search_subtree()
    pkiuser_writer = ldap3.Writer.from_cursor(pkiuser_reader)

    tcerts = tbad = texpired = tpruned = 0
    for pkiuser in pkiuser_writer:
        ncerts = nbad = nexpired = npruned = 0
        for cert_der in pkiuser.userCertificate.values:
            ncerts += 1
            try:
                cert = x509.load_der_x509_certificate(cert_der)
            except ValueError:
                logger.exception(
                    "Unable to parse attribute userCertificate of entry %r",
                    pkiuser.entry_dn,
                )
                nbad += 1
                continue

            if cert.not_valid_after_utc < datum_now:
                nexpired += 1

                if cert.not_valid_after_utc < datum_prune:
                    npruned += 1
                    pkiuser.userCertificate -= cert_der
                    logger.debug(
                        "Pruning dn:%r issuer:%r serial:%r expired:%s subject:%r",
                        pkiuser.entry_dn,
                        cert.issuer,
                        cert.serial_number,
                        cert.not_valid_after_utc.isoformat(),
                        cert.subject,
                    )

        princ_name = (
            pkiuser.krbCanonicalName.value
            if "krbCanonicalNAme" in pkiuser.entry_attributes
            else pkiuser.krbPrincipalName.values[0]
        )
        logger.info(
            "principal:%s certificates:%r bad:%r expired:%r pruned:%r",
            princ_name,
            ncerts,
            nbad,
            nexpired,
            npruned,
        )
        tcerts += ncerts
        tbad += nbad
        texpired += nexpired
        tpruned += npruned

    logger.info(
        "Total certificates:%r bad:%r expired:%r pruned:%r",
        tcerts,
        tbad,
        texpired,
        tpruned,
    )

    if is_dry_run():
        logger.info("Not committing changes (dry-run mode)")
    elif not rtc_synchronized:
        logger.info("Not committing changes (RTC not synchronized)")
    else:
        pkiuser_writer.commit()
        logger.info("Changes committed")

    return 0


def is_rtc_synchronized():
    bus = dbus.SystemBus()
    td_obj = bus.get_object("org.freedesktop.timedate1", "/org/freedesktop/timedate1")
    return td_obj.Get(
        "org.freedesktop.timedate1",
        "NTPSynchronized",
        dbus_interface=dbus.PROPERTIES_IFACE,
    )


def is_dry_run():
    return bool(int(os.environ.get("IPA_CERT_PRUNE_DRY_RUN", "1")))


if __name__ == "__main__":
    basicConfig(level=os.environ.get("IPA_CERT_PRUNE_LOG_LEVEL", "INFO").upper())
    sys.exit(main(sys.argv))
