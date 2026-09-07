"""User API - Modern webapp with FastAPI and GraphQL vulnerabilities."""

from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
import jwt
from typing import Optional

app = FastAPI()

# Database
engine = create_engine('sqlite:///users.db')
SessionLocal = sessionmaker(bind=engine)

class UserCreate(BaseModel):
    username: str
    email: str
    password: str

class UserResponse(BaseModel):
    id: int
    username: str
    email: str

def get_db():
    """Database dependency."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.post("/api/users", response_model=UserResponse)
def create_user(user: UserCreate, db = Depends(get_db)):
    """Create user - VULNERABLE: ORM injection, mass assignment."""
    # VULNERABILITY 1: ORM Injection (Line 32)
    # Raw SQL with user input
    query = text(f"INSERT INTO users (username, email, password) VALUES ('{user.username}', '{user.email}', '{user.password}')")
    db.execute(query)
    db.commit()
    
    # VULNERABILITY 2: Mass Assignment (Line 36)
    # Accepting all fields from user without validation
    user_dict = user.dict()  # Includes password, could include role, admin flags
    # Should only accept specific fields
    
    return UserResponse(id=1, username=user.username, email=user.email)

@app.get("/api/users/{user_id}")
def get_user(user_id: int, db = Depends(get_db)):
    """Get user - VULNERABLE: IDOR, SQL injection."""
    # VULNERABILITY 3: IDOR (Line 44)
    # No authorization check
    # Any authenticated user can access any user's data
    
    # VULNERABILITY 4: SQL Injection (Line 47)
    query = text(f"SELECT * FROM users WHERE id = {user_id}")
    result = db.execute(query)
    user = result.fetchone()
    
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    return {"id": user[0], "username": user[1], "email": user[2]}

@app.put("/api/users/{user_id}")
def update_user(user_id: int, user_data: dict, db = Depends(get_db)):
    """Update user - VULNERABLE: IDOR, privilege escalation."""
    # VULNERABILITY 5: Privilege Escalation (Line 58)
    # User can update their own role to 'admin'
    # No validation that role field cannot be changed by user
    if 'role' in user_data:
        # Should reject or ignore role updates from non-admin users
        pass
    
    # VULNERABILITY 6: IDOR (Line 63)
    # No check if user_id matches authenticated user
    # User can update any user's data
    
    query = text(f"UPDATE users SET email = '{user_data.get('email')}' WHERE id = {user_id}")
    db.execute(query)
    db.commit()
    
    return {"message": "User updated"}

# GraphQL-like query endpoint
@app.post("/api/graphql")
def graphql_query(query: str, db = Depends(get_db)):
    """GraphQL query - VULNERABLE: GraphQL injection, N+1 queries."""
    # VULNERABILITY 7: GraphQL Injection (Line 76)
    # User-controlled GraphQL query without validation
    # Could perform expensive queries, access unauthorized data
    
    # VULNERABILITY 8: N+1 Query Problem (Line 79)
    # Not shown here but common in GraphQL
    # Multiple database queries for related data
    
    # Simplified - in real GraphQL, this would parse and execute query
    if "users" in query.lower():
        result = db.execute(text("SELECT * FROM users"))
        return {"data": {"users": [dict(row) for row in result]}}
    
    return {"data": {}}

