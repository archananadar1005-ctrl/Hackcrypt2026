"""
Celery Worker Configuration
Run this in a separate terminal: python celery_worker.py
This worker processes background scanning tasks
"""

from app import celery, app
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

if __name__ == "__main__":
    logger.info("Starting Celery Worker...")
    logger.info("Make sure Redis is running on localhost:6379")
    
    # Ensure broker is set to Redis before starting worker
    celery.conf.broker_url = 'redis://localhost:6379/0'
    celery.conf.result_backend = 'redis://localhost:6379/0'
    
    # Start the worker
    celery.worker_main([
        'worker',
        '-b', 'redis://localhost:6379/0',
        '--loglevel=info',
        '--concurrency=4',  # Allow up to 4 concurrent scans
        '--time-limit=3600',  # Max 1 hour per task
        '--soft-time-limit=3000',  # Warn at 50 minutes
    ])
