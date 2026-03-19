from flask import Flask, request, jsonify
from flask_cors import CORS
import mysql
import mysql.connector
from mysql.connector import Error
from werkzeug.security import check_password_hash, generate_password_hash
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
import re
import datetime

app = Flask(__name__)

db_config = {
    'host': 'localhost',
    'user': 'root',
    'password': '',
    'database': 'restAPI' 
}

def get_db_connection():
    """Get a database connection"""
    try:
        connection = mysql.connector.connect(**db_config)
        return connection
    except Error as e:
        print(f"Error connecting to MySQL: {e}")
        return None

app.config['JWT_SECRET_KEY'] = 'your_jwt_secret_key'
jwt = JWTManager(app)

@app.route('/', methods=['GET'])
def index():
    return '''<h1>Documentation</h1>
    <ul><li>POST/login - Login with username/password, returns JWT token</li>
    <li>GET/users - Requires JWT token in Authorization header (Bearer &lt;token&gt;)</li>
    <li>PUT/users/&lt;id&gt; - Requires JWT token</li>
    <li>GET/users/&lt;id&gt; - Public</li>
    <li>POST/users - Public (create new user)</li>
    </ul>
    <p>For protected routes, include: Authorization: Bearer &lt;your_jwt_token&gt;</p>'''
print(generate_password_hash("milo"))


@app.route('/users', methods=['GET'])
@jwt_required()
def get_users():
    """Get all users"""
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    sql = "SELECT * FROM users"
    cursor.execute(sql)
    users = cursor.fetchall()
   
    return jsonify(users)

@app.route('/users/<int:user_id>', methods=['GET'])
@jwt_required()
def get_user(user_id):
    """Get user by ID"""
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    # hämta ENDAST user med id
    sql = "SELECT * FROM users WHERE id = %s"
    cursor.execute(sql, (user_id,))
    user = cursor.fetchone()
    if not user: # saknades personen i databasen?
        return jsonify({'error': 'User not found'}), 404
   
    return jsonify(user)


@app.route('/users', methods=['POST'])
@jwt_required()
def create_user():
    """Create a new user"""
    data = request.get_json(silent=True)
    
    valid, errors = is_valid_user_data(data)
    if valid:
        username = data.get('username')
        email = data.get('email')
        password = data.get('password')
        created_at = data.get('created_at')
        
        # Hash the password
        password_hash = generate_password_hash(password)

        connection = get_db_connection()
    
        cursor = connection.cursor()
        sql = "INSERT INTO users (username, email, password, created_at) VALUES (%s, %s, %s, %s)"
        cursor.execute(sql, (username, email, password_hash, created_at))

        connection.commit() # commit() gör klart skrivningen till databasen
        user_id = cursor.lastrowid # cursor.lastrowid innehåller id på raden som skapades i DB
        
        user = {
        'id': user_id,
        'username': username,
        'email': email,
        'created_at': created_at
        }
        return jsonify(user), 201

    else:
        return jsonify(errors), 422
    

   

def is_valid_user_data(data):
    errors = {}
    if not data:
        errors['data'] = 'No data provided'
        return False, errors
    
    if 'username' not in data or not isinstance(data['username'], str) or not data['username'].strip():
        errors['username'] = 'Username is required and must be a non-empty string'
    
    if 'email' not in data or not isinstance(data['email'], str) or not re.match(r'^[^@]+@[^@]+\.[^@]+$', data['email']):
        errors['email'] = 'A valid email address is required'
    
    if 'password' not in data or not isinstance(data['password'], str) or len(data['password']) < 6:
        errors['password'] = 'Password is required and must be at least 6 characters long'
    
    if 'created_at' not in data or not isinstance(data['created_at'], str):
        errors['created_at'] = 'Created_at is required and must be a string'
    else:
        try:
            datetime.datetime.fromisoformat(data['created_at'])
        except ValueError:
            errors['created_at'] = 'Created_at must be a valid ISO date string (e.g., 2023-01-01T00:00:00)'
    
    if errors:
        return False, errors
    return True, {}

@app.route('/users/<int:user_id>', methods=['PUT'])
@jwt_required()
def update_user(user_id):
    connection = get_db_connection()
    # 1. Hämta data från body (req.body)
    data = request.get_json(silent=True)
    cursor = connection.cursor(dictionary=True)
   
    #lägg till verifiering av data här vid behov, skicka t.ex. status 400
    username = data.get('username')
    email = data.get('email')
    created_at = data.get('created_at')
    # skapa databaskoppling (kod bortklippt) och använd UPDATE för att uppdatera databasen
    sql = """UPDATE users SET username = %s, email = %s, created_at = %s WHERE id = %s"""
   
    # 3. Kör frågan med en tupel av värden
    cursor.execute(sql, (username, email, created_at, user_id))
    connection.commit() # commit() gör klart uppdateringen i databasen

    if cursor.rowcount == 0:
        return jsonify({"error": "Användaren hittades inte"}), 404

    connection.close()

    return jsonify({"message": "Användare uppdaterad", "id": user_id}), 200

@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login. GET returns a simple HTML form for manual testing.
    POST accepts JSON or form-encoded body (username + password).
    """
    if request.method == 'GET':
        return '''
        <h1>Login</h1>
        <form method="post" action="/login">
          <label>Username: <input type="text" name="username"/></label><br/>
          <label>Password: <input type="password" name="password"/></label><br/>
          <button type="submit">Login</button>
        </form>
        '''

    # POST: accept JSON or form data
    data = request.get_json(silent=True) or request.form
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({'error': 'Missing username or password'}), 400

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    sql = "SELECT * FROM users WHERE username = %s"
    cursor.execute(sql, (username,))
    user = cursor.fetchone()

    if not user or not check_password_hash(user.get('password', ''), password):
        return jsonify({'error': 'Invalid username or password'}), 401

    # Create JWT token
    access_token = create_access_token(identity=user['username'])

    return jsonify(access_token=access_token), 200



if __name__ == '__main__':
    # CORS(app)
    app.run(host='0.0.0.0', port=5000, debug=True)


