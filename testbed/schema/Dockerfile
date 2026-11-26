FROM ghcr.io/digininja/dvwa@sha256:535a4be131663e8ad1d6e67d830676c495df35edc8a4c004d4634f4d96ae7474

COPY schema.php request.php manage.php patch.php defense.php /opt/dvwa-schema/
RUN php /opt/dvwa-schema/patch.php \
 && install -o www-data -g www-data -m 0660 /dev/null /run/dvwa-schema.lock \
 && install -d -o www-data -g www-data -m 0770 /var/lib/dvwa-defense \
 && install -o www-data -g www-data -m 0660 /dev/null /var/lib/dvwa-defense/control.lock \
 && printf '%s\n' 'auto_prepend_file=/opt/dvwa-schema/request.php' > /usr/local/etc/php/conf.d/dvwa-schema.ini
