"""Shared constants. Whitelists here are the single source of truth for validation and DB CHECK constraints."""

CATEGORIES = ("Academic", "Financial", "Wellbeing", "Disability", "Accommodation", "Other")
STATUSES = ("New", "In Progress", "Awaiting Student", "Closed")
PRIORITIES = ("Low", "Normal", "High", "Urgent")
ROLES = ("student", "staff", "admin")

APP_NAME = "Student Support Case Management"
PER_PAGE = 15
MAX_PASSWORD_LENGTH = 128
MIN_PASSWORD_LENGTH = 12
