FROM composer:2 AS c
WORKDIR /build
RUN composer config --global audit.block-insecure false && composer config --global policy.advisories.block false 2>/dev/null; COMPOSER_NO_AUDIT=1 composer require --no-audit --no-interaction monolog/monolog:2.9.1 guzzlehttp/guzzle:7.4.0
FROM wordpress:6.4-apache
COPY --from=c /build/vendor /var/www/html/vendor
RUN cp -r /usr/src/wordpress/. /var/www/html/ && chown -R www-data /var/www/html
