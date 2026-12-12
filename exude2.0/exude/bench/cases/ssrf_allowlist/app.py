ALLOWED_HOSTS = ["api.internal"]


def fetch_url(request):
    url = request.args.get("url")
    host = url_host(url)
    if host not in ALLOWED_HOSTS:
        raise ValueError("host rejected")
    response = requests.get(url, verify=True)
    return response.text
