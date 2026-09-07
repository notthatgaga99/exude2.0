"""Django Views - Security vulnerabilities.

Vulnerabilities:
- SQL injection
- XSS vulnerabilities
- CSRF bypass
- Insecure deserialization
- Missing authorization
"""

from django.shortcuts import render
from django.http import JsonResponse, HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.db import connection
import pickle
import json

# Security Issue: CSRF protection disabled
@csrf_exempt
def user_search(request):
    """User search with SQL injection."""
    query = request.GET.get('q', '')
    
    # SQL injection vulnerability
    with connection.cursor() as cursor:
        sql = f"SELECT * FROM users WHERE username LIKE '%{query}%'"
        cursor.execute(sql)
        results = cursor.fetchall()
    
    return JsonResponse({"users": [dict(row) for row in results]})

# Security Issue: No authentication required
def get_user_data(request, user_id):
    """Get user data - missing authorization."""
    # SQL injection vulnerability
    with connection.cursor() as cursor:
        sql = f"SELECT * FROM users WHERE id = {user_id}"
        cursor.execute(sql)
        user = cursor.fetchone()
    
    if user:
        # Missing: Authorization check
        # Missing: Data filtering
        # Exposes sensitive data
        return JsonResponse({
            "id": user[0],
            "username": user[1],
            "email": user[2],
            "password_hash": user[3],  # Should never be exposed
            "api_keys": user[4]  # Should never be exposed
        })
    
    return JsonResponse({"error": "User not found"}, status=404)

# Security Issue: CSRF protection disabled
@csrf_exempt
def process_data(request):
    """Process data with insecure deserialization."""
    data_format = request.POST.get('format', 'json')
    data = request.POST.get('data')
    
    if data_format == 'pickle':
        # Insecure deserialization
        try:
            deserialized = pickle.loads(data.encode())
            return JsonResponse({"processed": str(deserialized)})
        except Exception as e:
            return JsonResponse({"error": str(e)}, status=400)
    
    elif data_format == 'json':
        try:
            parsed = json.loads(data)
            return JsonResponse({"processed": parsed})
        except Exception as e:
            return JsonResponse({"error": str(e)}, status=400)
    
    return JsonResponse({"error": "Unsupported format"}, status=400)

# Security Issue: XSS vulnerability
def render_template(request):
    """Render template with XSS vulnerability."""
    user_input = request.GET.get('name', '')
    
    # XSS vulnerability - user input not escaped
    html = f"<h1>Hello, {user_input}!</h1>"
    
    return HttpResponse(html)

# Security Issue: No authentication
def admin_panel(request):
    """Admin panel - missing authentication."""
    # Missing: @login_required decorator
    # Missing: Permission check
    # Missing: Role check
    
    return JsonResponse({"admin_data": "sensitive_admin_information"})

# Security Issue: Insecure file upload
@csrf_exempt
def upload_file(request):
    """File upload - insecure implementation."""
    if request.method == 'POST':
        file = request.FILES.get('file')
        
        # Missing: File type validation
        # Missing: File size limit
        # Missing: File content validation
        # Missing: Virus scanning
        
        # Insecure - saves with original filename
        with open(f'/uploads/{file.name}', 'wb+') as destination:
            for chunk in file.chunks():
                destination.write(chunk)
        
        return JsonResponse({"status": "uploaded", "filename": file.name})
    
    return JsonResponse({"error": "Method not allowed"}, status=405)

