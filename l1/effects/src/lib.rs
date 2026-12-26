//! A sequential effect runner shared between wallet operations and host applications.
use serde::Serialize;
use std::cell::RefCell;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Fault<D = ()> {
    Message(String),
    Coded {
        code: &'static str,
        message: String,
        #[serde(flatten)]
        details: Option<D>,
    },
}

impl<D> Fault<D> {
    pub fn new(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }

    pub fn coded(code: &'static str, message: impl Into<String>) -> Self {
        Self::Coded {
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Message(message) | Self::Coded { message, .. } => message,
        }
    }

    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Message(_) => None,
            Self::Coded { code, .. } => Some(code),
        }
    }
}

impl<D> From<&str> for Fault<D> {
    fn from(message: &str) -> Self {
        Self::new(message)
    }
}

struct Slot<Q, R> {
    request: Option<Q>,
    response: Option<R>,
}

pub struct Host<Q, R>(Rc<RefCell<Slot<Q, R>>>);

impl<Q, R> Clone for Host<Q, R> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<Q, R> Host<Q, R> {
    pub async fn call(&self, request: Q) -> R {
        self.0.borrow_mut().request = Some(request);
        poll_fn(|_| match self.0.borrow_mut().response.take() {
            Some(value) => Poll::Ready(value),
            None => Poll::Pending,
        })
        .await
    }
}

/// One single-threaded operation. Its only suspension point is a sequential host call.
pub struct Machine<Q, R, T> {
    host: Host<Q, R>,
    task: Option<Pin<Box<dyn Future<Output = T>>>>,
}

pub enum Step<Q, T> {
    Request(Q),
    Done(T),
}

pub enum StepError {
    Complete,
    MissingRequest,
}

impl<Q, R, T> Machine<Q, R, T> {
    pub fn new<F: Future<Output = T> + 'static>(start: impl FnOnce(Host<Q, R>) -> F) -> Self {
        let host = Host(Rc::new(RefCell::new(Slot {
            request: None,
            response: None,
        })));
        let task = Box::pin(start(host.clone()));
        Self {
            host,
            task: Some(task),
        }
    }

    pub fn step(&mut self, response: Option<R>) -> Result<Step<Q, T>, StepError> {
        let task = self.task.as_mut().ok_or(StepError::Complete)?;
        self.host.0.borrow_mut().response = response;
        match task.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => {
                self.task = None;
                Ok(Step::Done(result))
            }
            Poll::Pending => self
                .host
                .0
                .borrow_mut()
                .request
                .take()
                .map(Step::Request)
                .ok_or(StepError::MissingRequest),
        }
    }
}

impl<Q, R, T> Machine<Q, R, Result<T, Fault>> {
    /// Drive an operation entirely in Rust when its inputs are already local.
    /// Uses the same requests and validation as an asynchronous host.
    pub fn resolve(mut self, mut reply: impl FnMut(Q) -> Result<R, Fault>) -> Result<T, Fault> {
        let mut next = None;
        loop {
            match self
                .step(next)
                .map_err(|_| Fault::new("operation closed"))?
            {
                Step::Done(value) => return value,
                Step::Request(request) => next = Some(reply(request)?),
            }
        }
    }
}
