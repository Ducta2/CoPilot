import os
from typing import List
from typing import Optional

from fastapi import HTTPException
from loguru import logger

# ! New with Async
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from sqlalchemy.orm import selectinload
from sqlmodel import select

from app.auth.models.users import SOC_ROLES
from app.auth.models.users import Password
from app.auth.models.users import Role
from app.auth.models.users import User
from app.auth.models.users import UserCustomerAccess
from app.db.db_session import async_engine
from app.middleware.search_query import SearchParams
from app.middleware.search_query import apply_search_limit

passwords_in_memory = {}

ADMIN_INITIAL_PASSWORD_FILE_ENV = "ADMIN_INITIAL_PASSWORD_FILE"
DEFAULT_ADMIN_INITIAL_PASSWORD_FILE = "/opt/logs/initial-admin-password"


def _write_initial_admin_password(password: str) -> str:
    """Write the first admin password to an owner-only file and return its path.

    An existing file is kept: it belongs to an earlier first boot and may be the only copy.
    """
    path = os.environ.get(ADMIN_INITIAL_PASSWORD_FILE_ENV) or DEFAULT_ADMIN_INITIAL_PASSWORD_FILE
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return f"{path} (already present, left unchanged)"
    with os.fdopen(fd, "w") as handle:
        handle.write(password + "\n")
    return path


def select_all_users_sync(session: Session) -> List[User]:
    """
    Retrieves all Users from the database with their role information.

    Args:
        session: The database session to use for the query.

    Returns:
        List[User]: A list of all Users in the database with role information loaded.
    """
    result = session.exec(select(User).options(selectinload(User.role)))
    return result.all()


async def select_all_users(search: Optional[str] = None, limit: Optional[int] = None):
    """
    Async version: Retrieves Users from the database with their role information.

    ``search`` narrows the result to users whose username or email contains the
    string; ``limit`` caps the count. Both power the global search palette so it
    never pulls the whole user list to filter client-side.

    Returns:
        List[User]: A list of Users in the database with role information loaded.
    """
    async with AsyncSession(async_engine) as session:
        statement = select(User).options(selectinload(User.role))
        statement = apply_search_limit(statement, SearchParams(search=search, limit=limit), User.username, User.email)
        result = await session.execute(statement)
        return result.scalars().all()


async def select_assignable_users(search: Optional[str] = None, limit: Optional[int] = None) -> List[tuple]:
    """``(id, username)`` of the SOC users (admin, analyst) an alert or case can be assigned to.

    The narrow counterpart of ``select_all_users`` for assignee pickers: no email, role or
    last login, and never the scheduler or a customer portal account.
    """
    async with AsyncSession(async_engine) as session:
        statement = select(User.id, User.username).where(User.role_id.in_([role.value for role in SOC_ROLES])).order_by(User.username)
        statement = apply_search_limit(statement, SearchParams(search=search, limit=limit), User.username)
        result = await session.execute(statement)
        return [(row[0], row[1]) for row in result.all()]


async def find_user(name: str):
    """
    Find a user by their username.

    Args:
        name (str): The username of the user to find.

    Returns:
        User: The user object if found, None otherwise.
    """
    try:
        async with AsyncSession(async_engine) as session:
            statement = select(User).where(User.username == name)
            result = await session.execute(statement)
            return result.scalars().first()
    except Exception as e:
        logger.error(f"Error: {e}")
        return None


async def find_user_by_id(user_id: int):
    """Find a user by primary key with role loaded."""
    try:
        async with AsyncSession(async_engine) as session:
            result = await session.execute(
                select(User).where(User.id == user_id).options(selectinload(User.role)),
            )
            return result.scalars().first()
    except Exception as e:
        logger.error(f"Error: {e}")
        return None


def user_to_base_dict(user: User) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role_id": user.role_id,
        "role_name": user.role.name if user.role else None,
        "last_login_at": user.last_login_at,
    }


async def get_user_by_id(user_id: int) -> dict:
    user = await find_user_by_id(user_id)
    if user is None:
        raise HTTPException(status_code=404, detail=f"User {user_id} not found")
    return user_to_base_dict(user)


async def update_last_login(user_id: int) -> None:
    """Stamp the user's last successful-login time (issue #943).

    Best-effort, in its own session: a failure here (e.g. the column not yet migrated) is
    logged and swallowed so it can never break the login flow itself.
    """
    import datetime

    from sqlalchemy import update

    try:
        async with AsyncSession(async_engine) as session:
            await session.execute(update(User).where(User.id == user_id).values(last_login_at=datetime.datetime.utcnow()))
            await session.commit()
    except Exception as e:
        logger.error(f"Failed to update last_login_at for user {user_id}: {e}")


async def get_customer_codes_for_user(user_id: int) -> List[str]:
    """Customer codes assigned to a user via ``user_customer_access``.

    Used to build the ``customer_codes`` JWT claim the Customer Portal reads to populate
    its customer filter. Every token issued to a ``customer_user`` — login, 2FA
    completion and refresh — must carry it, or the portal ends up with no customers.
    """
    async with AsyncSession(async_engine) as session:
        result = await session.execute(select(UserCustomerAccess.customer_code).where(UserCustomerAccess.user_id == user_id))
        return list(result.scalars().all())


async def get_role(name: str):
    """
    Retrieve the role name for a given user name.

    Args:
        name (str): The name of the user.

    Returns:
        str: The name of the user's role.
    """
    async with AsyncSession(async_engine) as session:
        user = await find_user(name)
        if user:
            statement = select(Role).where(Role.id == user.role_id)
            result = await session.execute(statement)
            role = result.scalars().first()
            return role.name


async def check_admin_user_exists(session: AsyncSession) -> bool:
    """
    Check if admin user exists in the database
    If not, return False

    :param session: The database session
    :type session: AsyncSession
    :return: True if admin user exists, False otherwise
    :rtype: bool
    """
    statement = select(User).where(User.username == "admin")
    result = await session.execute(statement)
    user = result.scalars().first()
    return user is not None


async def check_scheduler_user_exists(session: AsyncSession) -> bool:
    """
    Check if scheduler user exists in the database
    If not, return False

    :param session: The database session to use for the query
    :type session: AsyncSession
    :return: True if the scheduler user exists, False otherwise
    :rtype: bool
    """
    statement = select(User).where(User.username == "scheduler")
    result = await session.execute(statement)
    user = result.scalars().first()
    return user is not None


async def create_admin_user(session: AsyncSession):
    """
    Check if the admin user exists in the database.
    If not, create the admin user.

    Parameters:
    - session: The database session to use for querying and committing changes.

    Returns:
    - None
    """
    if not await check_admin_user_exists(
        session,
    ):  # The check function needs to be passed the session as well
        # Create the admin user
        password_model = Password.generate(length=24)
        admin_user = User(
            username="admin",
            password=password_model.hashed,  # Assuming you store the hashed password
            email="admin@admin.com",
            role_id=1,  # Make sure the role_id corresponds to the admin role in your DB
        )
        session.add(admin_user)
        admin_username = admin_user.username
        await session.commit()
        logger.info(f"Added new admin user with username: {admin_username}")
        # TMGS: never log the password; hand it to the operator through an owner-only file.
        logger.warning(f"Initial admin password written to {_write_initial_admin_password(password_model.plain)}")
    else:
        logger.info("Admin user already exists.")
    return


async def create_scheduler_user(session: AsyncSession):
    """
    Check if the scheduler user exists in the database.
    If not, create the scheduler user.

    Parameters:
    - session: The database session to use for querying and committing changes.

    Returns:
    - None
    """
    if not await check_scheduler_user_exists(
        session,
    ):  # The check function needs to be passed the session as well
        # Create the scheduler user
        password_model = Password.generate(length=12)
        scheduler_user = User(
            username="scheduler",
            password=password_model.hashed,  # Assuming you store the hashed password
            email="scheduler@scheduler.com",
            role_id=3,  # Make sure the role_id corresponds to the scheduler role in your DB
        )
        session.add(scheduler_user)
        scheduler_username = scheduler_user.username
        password_plain = password_model.plain
        await session.commit()
        # TMGS: the password lives only in this process's memory; it is never logged.
        logger.info(f"Added new scheduler user with username: {scheduler_username}")
        passwords_in_memory["scheduler"] = password_plain
    else:
        logger.info("Scheduler user already exists.")
    return


async def remove_scheduler_user(session: AsyncSession):
    """
    Check if the scheduler user exists in the database.
    If so, remove the scheduler user.

    Args:
        session (AsyncSession): The async session object used for database operations.

    Returns:
        None
    """
    # Check if the scheduler user exists
    statement = select(User).where(User.username == "scheduler")
    result = await session.execute(statement)
    scheduler_user = result.scalars().first()

    if scheduler_user:
        # Remove the scheduler user
        await session.delete(scheduler_user)
        await session.commit()  # This is awaited because commit is async
        logger.info("Scheduler user removed.")
    else:
        logger.info("Scheduler user does not exist.")


def get_scheduler_password():
    """
    Retrieve the scheduler user's unhashed password from memory.

    Returns:
        str: The unhashed password of the scheduler user.
    """
    return passwords_in_memory.get("scheduler")


async def delete_user(user_id: int, session: AsyncSession):
    """
    Delete a user from the database.

    Args:
        user_id (int): The ID of the user to delete.
        session (AsyncSession): The database session to use for the operation.

    Returns:
        None
    """
    # First check if user exists
    statement = select(User).where(User.id == user_id)
    result = await session.execute(statement)
    user = result.scalars().first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    if user.id == 1:
        raise HTTPException(status_code=403, detail="Cannot delete admin user")

    # Database operations in try block
    try:
        # Delete related customer access records first
        from sqlalchemy import delete as sql_delete

        from app.middleware.customer_access import customer_access_handler

        await session.execute(sql_delete(UserCustomerAccess).where(UserCustomerAccess.user_id == user_id))

        await session.delete(user)
        await session.commit()
        customer_access_handler.forget_accessible_customers(session, user_id)
        logger.info(f"User with ID {user_id} deleted.")
    except Exception as e:
        await session.rollback()
        logger.error(f"Error deleting user {user_id}: {str(e)}")
        raise HTTPException(status_code=500, detail="Error deleting user")

    return {"message": "User deleted successfully.", "success": True}
