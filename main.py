# main.py

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
import mysql.connector
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta

# --- Configuration & Setup ---

# Password Hashing Setup
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# JWT Configuration
SECRET_KEY = "neeva"  # Change this to a random string
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Initialize FastAPI app
app = FastAPI()

# Tell FastAPI where to get the token from. This enables the "Authorize" button in the docs.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# --- Database Connection ---

def get_db_connection():
    """Establishes and returns a database connection."""
    try:
        conn = mysql.connector.connect(
            host="localhost",
            user="root",
            password="",
            database="daknet"
        )
        return conn
    except mysql.connector.Error as err:
        print(f"Error: {err}")
        return None

# --- Pydantic Models (Data Validation) ---

class UserCreate(BaseModel):
    """Model for user registration and login data."""
    username: str
    email: str
    password: str

class TokenData(BaseModel):
    """Model for the data encoded in the JWT token."""
    username: str | None = None
    
class CodeToScan(BaseModel):
    """Model for the code submission."""
    source_code: str
    language: str

# --- Security & Helper Functions ---

def verify_password(plain_password, hashed_password):
    """Verifies a plain password against a hashed one."""
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    """Hashes a plain password."""
    return pwd_context.hash(password)

def create_access_token(data: dict):
    """Creates a JWT access token."""
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

async def get_current_user(token: str = Depends(oauth2_scheme)):
    """
    Decodes the JWT token to get the current user.
    This function will be used as a dependency for protected endpoints.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        token_data = TokenData(username=username)
    except JWTError:
        raise credentials_exception
    
    db = get_db_connection()
    if not db:
        raise HTTPException(status_code=500, detail="Database connection failed.")
    
    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT id, username, email FROM users WHERE username = %s", (token_data.username,))
    user = cursor.fetchone()
    cursor.close()
    db.close()
    
    if user is None:
        raise credentials_exception
        
    return user


# --- API Endpoints ---

@app.post("/register/", status_code=status.HTTP_201_CREATED)
def register_user(user: UserCreate):
    """Handles new user registration."""
    db = get_db_connection()
    if not db:
        raise HTTPException(status_code=500, detail="Database connection failed.")
    
    cursor = db.cursor()
    hashed_password = get_password_hash(user.password)
    
    try:
        # Check if username or email already exists
        query_check = "SELECT username FROM users WHERE username = %s OR email = %s"
        cursor.execute(query_check, (user.username, user.email))
        if cursor.fetchone():
            raise HTTPException(status_code=400, detail="Username or email already registered.")

        # Insert new user
        query_insert = "INSERT INTO users (username, email, hashed_password) VALUES (%s, %s, %s)"
        cursor.execute(query_insert, (user.username, user.email, hashed_password))
        db.commit()
    except mysql.connector.Error as err:
        # This will now catch errors from both the SELECT and INSERT queries
        raise HTTPException(status_code=500, detail=f"Database operation failed: {err}")
    finally:
        # This ensures the database connection is always closed
        cursor.close()
        db.close()
        
    return {"message": f"User '{user.username}' registered successfully."}


@app.post("/login/")
def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends()):
    """Handles user login and returns a JWT access token."""
    db = get_db_connection()
    if not db:
        raise HTTPException(status_code=500, detail="Database connection failed.")
        
    cursor = db.cursor(dictionary=True)
    
    try:
        query = "SELECT * FROM users WHERE username = %s"
        cursor.execute(query, (form_data.username,))
        user = cursor.fetchone()
        
        if not user or not verify_password(form_data.password, user['hashed_password']):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect username or password",
                headers={"WWW-Authenticate": "Bearer"},
            )
            
        access_token = create_access_token(data={"sub": user['username']})
        return {"access_token": access_token, "token_type": "bearer"}
    finally:
        # This ensures the database connection is always closed
        cursor.close()
        db.close()


@app.post("/scan-code/")
async def scan_source_code(
    code: CodeToScan, 
    current_user: dict = Depends(get_current_user)
):
    """
    This is a protected endpoint for scanning source code.
    It requires a valid JWT access token.
    """
    username = current_user['username']
    
    # --- THIS IS WHERE YOUR CORE PROJECT LOGIC WILL GO ---
    # 1. Take code.source_code and code.language.
    # 2. Prepare it for your LLM.
    # 3. Send it to the LLM for vulnerability analysis.
    # 4. Get the results back.
    # 5. Process the results and return them to the user.
    # ---------------------------------------------------------
    
    # For now, we'll just return a confirmation message.
    return {
        "message": f"Hello, {username}! Your {code.language} code has been received and is being scanned.",
        "received_code_snippet": code.source_code[:100] + "..."
    }

