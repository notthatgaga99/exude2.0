def fetch_url(request):
    url = request.args.get("url")
    response = requests.get(url, verify=False)
    return response.text
