# NGINX

Much like Apache, NGINX is a web server but it can also be used as a reverse proxy, load balancer, and HTTP cache.  The installation and setup is very similar.

```
$ sudo apt install nginx
```

The default configuration file is located at `/etc/nginx/sites-enabled/default` and the web root is `/var/www/html`.  Modify the `location /` block of the config file to proxy all traffic to the team server.

```
location / {
	proxy_pass http://10.0.0.5;
    include proxy_params;
}
```

Then restart NGINX.

```
$ sudo systemctl restart nginx
```

You can now run a Beacon and NGINX will proxy the traffic through to the team server.

NGINX doesn't support .htaccess files, so our various filtering rules have to go directly in the configuration file.  All of the previous theory is still the same.

The `location /` directive tells NGINX to match on any request.  We can change this so that only the locations (URIs) expected by our profile should be proxied, and everything else should 404.  My preference is to have separate location directives for the http-get and http-post URIs.

```
# proxy __utm.gif
location ~* /__utm.gif {
	proxy_pass http://10.0.0.5;
    include proxy_params;
}

# proxy ___utm.gif
location ~* /___utm.gif {
	proxy_pass http://10.0.0.5;
    include proxy_params;
}

# catch all
location / {
	return 404;
}
```

`~*` represents a case-insensitive expression and `!` can be used for a non-match.

> [!INFO] Info
> The location directive supports regex, so if your profile generates random URIs like `/[a|b|c|d]/ytrewq/get.js`, then you can match them using `location ~* /(a|b|c)/ytrewq/get.js`.

We can also use the `$request_method` and `$query_string` variables to check for the correct HTTP method and URL parameters.

```
# proxy __utm.gif
location ~* /__utm.gif {
	# must be a GET
	if ($request_method !~* GET ) {
    	return 404;
    }

	# parameters must match
	if ($query_string !~ ^utmac=UA-2202604-2&utmcn=1&utmcs=ISO-8859-1&utmsr=1280x1024&utmsc=32-bit&utmul=en-US&utmcc=__utma.+$) {
    	return 404;
	}

    # yeet
    proxy_pass http://10.0.0.5;
    include proxy_params;
}

# proxy ___utm.gif
location ~* /___utm.gif {
	# must be a POST
	if ($request_method !~* POST ) {
    	return 404;
    }

	# parameters must match
	if ($query_string !~ ^utmac=UA-220[0-9]+-2&utmcn=1&utmcs=ISO-8859-1&utmsr=1280x1024&utmsc=32-bit&utmul=en-US) {
    	return 404;
	}

    # yeet
	proxy_pass http://10.0.0.5;
    include proxy_params;
}

# catch all
location / {
	return 404;
}
```

## Payloads

Don't forget to add the relevant entries if you're also hosting files and payloads on Cobalt Strike's built-in web server (this would be more relevant for your initial access server).  You can restrict access to the payloads based on properties such as the client's IP address (via the `$remote_addr` variable).  This prevents the files being accessed from locations outside of your target's environment.

```
location /payload {
	if ($remote_addr !~ x.x.x.x) {
    	return 404;
	}

    proxy_pass http://10.0.0.5;
}
```

Instead of returning a 404, you can return arbitrary content or redirect them to a different URL entirely.  Here are two examples:

```
location /payload {
	if ($remote_addr !~ x.x.x.x) {
    	return 200 "Nothing to see here...";
	}

	proxy_pass http://10.0.0.5;
}

...

location /payload {
	if ($remote_addr !~ x.x.x.x) {
    	return 301 https://www.google.com/;
	}

	proxy_pass http://10.0.0.5;
}
```
