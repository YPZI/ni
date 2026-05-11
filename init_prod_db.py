from frontend import app, db, User
from werkzeug.security import generate_password_hash

def init_db():
    with app.app_context():
        # Create tables
        db.create_all()
        
        # Delete all existing users
        User.query.delete()
        
        # Create the Owner account
        owner = User(
            username='x',
            password=generate_password_hash('Torstai2#'),
            is_owner=True,
            is_admin=True,
            donated_amount=1337.0,
            balance=1000000.0, # Give owner some starting bread
            bio="The Architect."
        )
        
        db.session.add(owner)
        db.session.commit()
        print("Production DB Initialized. User 'x' created as Owner. All other users purged.")

if __name__ == "__main__":
    init_db()
