#include "compat/listener_connection_setup_sources.hpp"

#include "robotweax/srt/codec.hpp"
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "compat/runtime_work_executor_service.hpp"
#endif

#include <algorithm>
#include <utility>

namespace robotweax::srt::compat {
namespace {

[[nodiscard]] ListenerConnectionSetupDispatchStatus dispatch_status(
    RuntimeScheduler::SubmitStatus status) noexcept
{
    switch (status) {
    case RuntimeScheduler::SubmitStatus::accepted:
        return ListenerConnectionSetupDispatchStatus::completed;
    case RuntimeScheduler::SubmitStatus::full:
        return ListenerConnectionSetupDispatchStatus::full;
    case RuntimeScheduler::SubmitStatus::stopped:
        return ListenerConnectionSetupDispatchStatus::stopped;
    case RuntimeScheduler::SubmitStatus::invalid:
        return ListenerConnectionSetupDispatchStatus::invalid;
    }
    return ListenerConnectionSetupDispatchStatus::invalid;
}

} // namespace

struct ListenerConnectionSetupEventSource::TimerContext {
    std::weak_ptr<ListenerConnectionSetupEventSource> source;
    ListenerConnectionSetupSourceEventKind kind =
        ListenerConnectionSetupSourceEventKind::failure;
    std::uint64_t generation = 0;
};

ListenerConnectionSetupEventSource::ListenerConnectionSetupEventSource(
    RuntimeScheduler& scheduler, std::uint64_t affinity,
    std::shared_ptr<DatagramInbox> inbox) noexcept
    : scheduler_(scheduler)
    , affinity_(affinity)
    , inbox_(std::move(inbox))
{
}

ListenerConnectionSetupEventSource::~ListenerConnectionSetupEventSource()
{
    stop();
}

ListenerConnectionSetupDispatchStatus ListenerConnectionSetupEventSource::start(
    std::chrono::steady_clock::time_point overall_deadline) noexcept
{
    const std::shared_ptr<ListenerConnectionSetupEventSource> owner =
        weak_from_this().lock();
    if (owner == nullptr || inbox_ == nullptr) {
        return ListenerConnectionSetupDispatchStatus::invalid;
    }
    {
        std::lock_guard lock(mutex_);
        if (started_ || stopped_ || closed_) {
            return ListenerConnectionSetupDispatchStatus::invalid;
        }
        started_ = true;
    }
    if (!inbox_->set_ready_handler(inbox_ready, owner)) {
        stop();
        return ListenerConnectionSetupDispatchStatus::invalid;
    }
    ListenerConnectionSetupDispatchStatus readiness_status =
        ListenerConnectionSetupDispatchStatus::completed;
    {
        std::lock_guard lock(mutex_);
        handler_registered_ = true;
        readiness_status = failure_;
    }
    if (readiness_status != ListenerConnectionSetupDispatchStatus::completed) {
        stop();
        return readiness_status;
    }

    std::shared_ptr<TimerContext> timer;
    try {
        timer = std::make_shared<TimerContext>(TimerContext {
            .source = owner,
            .kind = ListenerConnectionSetupSourceEventKind::overall_timeout,
        });
    } catch (...) {
        stop();
        return ListenerConnectionSetupDispatchStatus::allocation_failed;
    }
    const RuntimeScheduler::ScheduleResult scheduled =
        scheduler_.schedule_at(affinity_, overall_deadline,
            {
                .function = publish_timer,
                .context = std::move(timer),
            });
    if (scheduled.status != RuntimeScheduler::SubmitStatus::accepted) {
        stop();
        return dispatch_status(scheduled.status);
    }

    bool cancel = false;
    {
        std::lock_guard lock(mutex_);
        if (stopped_) {
            cancel = true;
        } else {
            overall_timer_ = scheduled.token;
        }
    }
    if (cancel) {
        cancel_timer(scheduled.token);
        return ListenerConnectionSetupDispatchStatus::stopped;
    }
    return ListenerConnectionSetupDispatchStatus::completed;
}

ListenerConnectionSetupDispatchStatus
ListenerConnectionSetupEventSource::arm_retry(
    std::uint32_t timeout_milliseconds) noexcept
{
    return arm_retry_at(std::chrono::steady_clock::now()
        + std::chrono::milliseconds {timeout_milliseconds});
}

ListenerConnectionSetupDispatchStatus
ListenerConnectionSetupEventSource::arm_retry_at(
    std::chrono::steady_clock::time_point deadline) noexcept
{
    RuntimeScheduler::TimerToken previous;
    std::uint64_t generation = 0;
    {
        std::lock_guard lock(mutex_);
        if (!started_ || stopped_ || closed_) {
            return ListenerConnectionSetupDispatchStatus::stopped;
        }
        previous = retry_timer_;
        retry_timer_ = {};
        generation = ++retry_generation_;
        if (generation == 0U) {
            generation = ++retry_generation_;
        }
    }
    cancel_timer(previous);

    std::shared_ptr<TimerContext> timer;
    try {
        timer = std::make_shared<TimerContext>(TimerContext {
            .source = weak_from_this(),
            .kind = ListenerConnectionSetupSourceEventKind::retry_timer,
            .generation = generation,
        });
    } catch (...) {
        fail(ListenerConnectionSetupDispatchStatus::allocation_failed);
        return ListenerConnectionSetupDispatchStatus::allocation_failed;
    }
    const RuntimeScheduler::ScheduleResult scheduled =
        scheduler_.schedule_at(affinity_, deadline,
            {
                .function = publish_timer,
                .context = std::move(timer),
            });
    if (scheduled.status != RuntimeScheduler::SubmitStatus::accepted) {
        const ListenerConnectionSetupDispatchStatus failure =
            dispatch_status(scheduled.status);
        fail(failure);
        return failure;
    }

    bool cancel = false;
    {
        std::lock_guard lock(mutex_);
        if (stopped_ || closed_ || retry_generation_ != generation) {
            cancel = true;
        } else {
            retry_timer_ = scheduled.token;
        }
    }
    if (cancel) {
        cancel_timer(scheduled.token);
        return ListenerConnectionSetupDispatchStatus::stopped;
    }
    return ListenerConnectionSetupDispatchStatus::completed;
}

void ListenerConnectionSetupEventSource::cancel_retry() noexcept
{
    RuntimeScheduler::TimerToken previous;
    {
        std::lock_guard lock(mutex_);
        previous = retry_timer_;
        retry_timer_ = {};
        ++retry_generation_;
        if (retry_generation_ == 0U) {
            ++retry_generation_;
        }
    }
    cancel_timer(previous);
}

ListenerConnectionSetupSourceEvent
ListenerConnectionSetupEventSource::wait() noexcept
{
    std::unique_lock lock(mutex_);
    for (;;) {
        ready_.wait(lock, [this] {
            return failure_ != ListenerConnectionSetupDispatchStatus::completed
                || closed_ || size_ != 0U || stopped_;
        });
        if (failure_ != ListenerConnectionSetupDispatchStatus::completed) {
            return {
                .kind = ListenerConnectionSetupSourceEventKind::failure,
                .failure = failure_,
            };
        }
        if (closed_ || size_ == 0U) {
            return {.kind = ListenerConnectionSetupSourceEventKind::closed};
        }
        const ListenerConnectionSetupSourceEvent event = events_[head_];
        head_ = (head_ + 1U) % events_.size();
        --size_;
        if (event.kind == ListenerConnectionSetupSourceEventKind::retry_timer
            && event.generation != retry_generation_) {
            continue;
        }
        return event;
    }
}

bool ListenerConnectionSetupEventSource::try_pop(
    ListenerConnectionSetupSourceEvent& event) noexcept
{
    std::lock_guard lock(mutex_);
    if (failure_ != ListenerConnectionSetupDispatchStatus::completed) {
        event = {
            .kind = ListenerConnectionSetupSourceEventKind::failure,
            .failure = failure_,
        };
        return true;
    }
    if (closed_) {
        event = {.kind = ListenerConnectionSetupSourceEventKind::closed};
        return true;
    }
    while (size_ != 0U) {
        event = events_[head_];
        head_ = (head_ + 1U) % events_.size();
        --size_;
        if (event.kind != ListenerConnectionSetupSourceEventKind::retry_timer
            || event.generation == retry_generation_) {
            return true;
        }
    }
    return false;
}

bool ListenerConnectionSetupEventSource::set_event_ready_handler(
    EventReadyFunction function, std::shared_ptr<void> context) noexcept
{
    if (function == nullptr || context == nullptr) {
        return false;
    }
    bool notify = false;
    {
        std::lock_guard lock(mutex_);
        if (event_ready_handler_ != nullptr || stopped_) {
            return false;
        }
        event_ready_handler_ = function;
        event_ready_context_ = std::move(context);
        notify = failure_ != ListenerConnectionSetupDispatchStatus::completed
            || closed_ || size_ != 0U;
    }
    if (notify) {
        notify_event_ready();
    }
    return true;
}

void ListenerConnectionSetupEventSource::clear_event_ready_handler() noexcept
{
    std::lock_guard lock(mutex_);
    event_ready_handler_ = nullptr;
    event_ready_context_.reset();
}

void ListenerConnectionSetupEventSource::acknowledge_inbox() noexcept
{
    {
        std::lock_guard lock(mutex_);
        inbox_pending_ = false;
        if (stopped_ || closed_) {
            return;
        }
    }
    if (inbox_->ready()) {
        request_inbox();
    }
}

void ListenerConnectionSetupEventSource::close() noexcept
{
    RuntimeScheduler::TimerToken retry;
    RuntimeScheduler::TimerToken overall;
    bool clear_handler = false;
    {
        std::lock_guard lock(mutex_);
        if (closed_) {
            return;
        }
        closed_ = true;
        retry = retry_timer_;
        overall = overall_timer_;
        retry_timer_ = {};
        overall_timer_ = {};
        clear_handler = handler_registered_;
        handler_registered_ = false;
    }
    if (clear_handler) {
        inbox_->clear_ready_handler();
    }
    cancel_timer(retry);
    cancel_timer(overall);
    ready_.notify_all();
    notify_event_ready();
}

void ListenerConnectionSetupEventSource::stop() noexcept
{
    RuntimeScheduler::TimerToken retry;
    RuntimeScheduler::TimerToken overall;
    bool clear_handler = false;
    {
        std::lock_guard lock(mutex_);
        if (stopped_) {
            return;
        }
        stopped_ = true;
        retry = retry_timer_;
        overall = overall_timer_;
        retry_timer_ = {};
        overall_timer_ = {};
        clear_handler = handler_registered_;
        handler_registered_ = false;
        event_ready_handler_ = nullptr;
        event_ready_context_.reset();
    }
    if (clear_handler && inbox_ != nullptr) {
        inbox_->clear_ready_handler();
    }
    cancel_timer(retry);
    cancel_timer(overall);
    ready_.notify_all();
}

void ListenerConnectionSetupEventSource::inbox_ready(void* context) noexcept
{
    static_cast<ListenerConnectionSetupEventSource*>(context)->request_inbox();
}

void ListenerConnectionSetupEventSource::publish_inbox_ready(
    void* context) noexcept
{
    auto& source = *static_cast<ListenerConnectionSetupEventSource*>(context);
    source.enqueue({
        .kind = ListenerConnectionSetupSourceEventKind::inbox_ready,
    });
}

void ListenerConnectionSetupEventSource::publish_timer(void* context) noexcept
{
    auto& timer = *static_cast<TimerContext*>(context);
    if (const auto source = timer.source.lock(); source != nullptr) {
        source->enqueue({
            .kind = timer.kind,
            .generation = timer.generation,
        });
    }
}

void ListenerConnectionSetupEventSource::request_inbox() noexcept
{
    const std::shared_ptr<ListenerConnectionSetupEventSource> owner =
        weak_from_this().lock();
    if (owner == nullptr) {
        return;
    }
    {
        std::lock_guard lock(mutex_);
        if (stopped_ || closed_ || inbox_pending_) {
            return;
        }
        inbox_pending_ = true;
    }
    const RuntimeScheduler::SubmitStatus submitted =
        scheduler_.submit(affinity_,
            {
                .function = publish_inbox_ready,
                .context = owner,
            });
    if (submitted == RuntimeScheduler::SubmitStatus::accepted) {
        return;
    }
    {
        std::lock_guard lock(mutex_);
        inbox_pending_ = false;
    }
    fail(dispatch_status(submitted));
}

void ListenerConnectionSetupEventSource::enqueue(
    ListenerConnectionSetupSourceEvent event) noexcept
{
    {
        std::lock_guard lock(mutex_);
        if (stopped_ || closed_) {
            return;
        }
        if (size_ == events_.size()) {
            failure_ = ListenerConnectionSetupDispatchStatus::full;
            head_ = 0U;
            size_ = 0U;
        } else {
            events_[(head_ + size_) % events_.size()] = event;
            ++size_;
        }
    }
    ready_.notify_one();
    notify_event_ready();
}

void ListenerConnectionSetupEventSource::fail(
    ListenerConnectionSetupDispatchStatus failure) noexcept
{
    {
        std::lock_guard lock(mutex_);
        if (stopped_ || closed_) {
            return;
        }
        failure_ = failure;
        head_ = 0U;
        size_ = 0U;
    }
    ready_.notify_all();
    notify_event_ready();
}

void ListenerConnectionSetupEventSource::cancel_timer(
    RuntimeScheduler::TimerToken token) noexcept
{
    if (token.valid()) {
        (void)scheduler_.cancel_timer(token);
    }
}

void ListenerConnectionSetupEventSource::notify_event_ready() noexcept
{
    EventReadyFunction handler = nullptr;
    std::shared_ptr<void> context;
    {
        std::lock_guard lock(mutex_);
        handler = event_ready_handler_;
        context = event_ready_context_;
    }
    if (handler != nullptr && context != nullptr) {
        handler(context.get());
    }
}

ListenerConnectionSetupActor::ListenerConnectionSetupActor(
    std::shared_ptr<RuntimeScheduler> scheduler, std::uint64_t affinity,
    std::shared_ptr<DatagramInbox> inbox, ListenerHandshakeAdmission admission,
    ListenerConnectionSetupSteps::Configuration configuration,
    std::size_t result_capacity)
    :
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    peer_authentication_(configuration.peer_authentication)
    , peer_retry_milliseconds_(configuration.hsv5.timeout_milliseconds)
    ,
#endif
    scheduler_(std::move(scheduler))
    , affinity_(affinity)
    , inbox_(std::move(inbox))
    , admission_(std::move(admission))
    , steps_(admission_, configuration)
    , local_socket_id_(configuration.hsv5.local_socket_id)
    , results_(std::max<std::size_t>(result_capacity, 1U))
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_) {
        peer_executor_ = acquire_runtime_work_executor();
    }
#endif
}

ListenerConnectionSetupActor::~ListenerConnectionSetupActor()
{
    stop();
}

ListenerConnectionSetupDispatchStatus ListenerConnectionSetupActor::start(
    std::chrono::steady_clock::time_point overall_deadline) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    peer_deadline_ = overall_deadline;
    if (peer_authentication_ && !peer_executor_)
        return ListenerConnectionSetupDispatchStatus::allocation_failed;
#endif
    std::shared_ptr<ListenerConnectionSetupActor> owner;
    try {
        owner = shared_from_this();
    } catch (...) {
        return ListenerConnectionSetupDispatchStatus::invalid;
    }
    if (scheduler_ == nullptr || inbox_ == nullptr) {
        return ListenerConnectionSetupDispatchStatus::invalid;
    }
    std::shared_ptr<ListenerConnectionSetupEventSource> source;
    try {
        source = std::make_shared<ListenerConnectionSetupEventSource>(
            *scheduler_, affinity_, inbox_);
    } catch (...) {
        finish_failure(
            ListenerConnectionSetupDispatchStatus::allocation_failed);
        return ListenerConnectionSetupDispatchStatus::allocation_failed;
    }
    {
        std::lock_guard lock(mutex_);
        if (started_ || terminal_) {
            return ListenerConnectionSetupDispatchStatus::invalid;
        }
        source_ = source;
        started_ = true;
    }
    if (!source->set_event_ready_handler(source_ready, std::move(owner))) {
        finish_failure(ListenerConnectionSetupDispatchStatus::invalid);
        return ListenerConnectionSetupDispatchStatus::invalid;
    }
    const ListenerConnectionSetupDispatchStatus source_status =
        source->start(overall_deadline);
    if (source_status != ListenerConnectionSetupDispatchStatus::completed) {
        // A queued handshake can drive the actor to its terminal result on a
        // scheduler thread before source startup returns; finishing stops the
        // source. That result is already published to the result handler, so
        // report a started actor instead of discarding a completed setup.
        {
            std::lock_guard lock(mutex_);
            if (terminal_
                && source_status
                    == ListenerConnectionSetupDispatchStatus::stopped) {
                return ListenerConnectionSetupDispatchStatus::completed;
            }
        }
        finish_failure(source_status);
        return source_status;
    }
    return request_run();
}

bool ListenerConnectionSetupActor::reject(int rejection_reason) noexcept
{
    std::lock_guard lock(mutex_);
    if (started_ || terminal_ || initial_rejection_reason_.has_value()) {
        return false;
    }
    initial_rejection_reason_ = rejection_reason;
    return true;
}

void ListenerConnectionSetupActor::close() noexcept
{
    bool run_inline = false;
    bool request_worker = false;
    {
        std::lock_guard lock(mutex_);
        if (terminal_) {
            return;
        }
        close_requested_ = true;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        cancel_external_sign_locked();
#endif
        if (!started_) {
            if (active_thread_ == std::thread::id {}) {
                active_thread_ = std::this_thread::get_id();
                run_inline = true;
            }
        } else {
            request_worker = true;
        }
    }
    if (run_inline) {
        finish_closed();
        std::lock_guard lock(mutex_);
        active_thread_ = {};
        completed_.notify_all();
        return;
    }
    if (request_worker) {
        (void)request_run();
    }
}

void ListenerConnectionSetupActor::stop() noexcept
{
    std::unique_lock lock(mutex_);
    close_requested_ = true;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    cancel_external_sign_locked();
#endif
    if (terminal_ && active_thread_ == std::thread::id {}) {
        return;
    }
    if (active_thread_ == std::this_thread::get_id()) {
        return;
    }
    if (active_thread_ == std::thread::id {}) {
        // Complete teardown inline rather than waiting on a queued task in the
        // shared worker pool, preventing worker-pool self-wait deadlocks when
        // multiple listeners evict or stop setups concurrently.
        active_thread_ = std::this_thread::get_id();
        lock.unlock();
        finish_closed();
        lock.lock();
        active_thread_ = {};
        completed_.notify_all();
        return;
    }
    completed_.wait(lock, [this] {
        return terminal_ && active_thread_ == std::thread::id {};
    });
}

ListenerConnectionSetupActorResult ListenerConnectionSetupActor::wait() noexcept
{
    std::unique_lock lock(mutex_);
    ready_.wait(lock, [this] {
        return size_ != 0U || terminal_;
    });
    if (size_ == 0U) {
        return {
            .kind = ListenerConnectionSetupActorResultKind::failure,
            .failure = failure_,
        };
    }
#if defined(__GNUC__) && !defined(__clang__)
// GCC 13 at -O2 reports the disengaged optional<PreparedProof> inside the
// moved result as possibly uninitialized. The optional is value-initialized
// in every slot; only the diagnostic is wrong.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
    ListenerConnectionSetupActorResult result = std::move(results_[head_]);
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
    head_ = (head_ + 1U) % results_.size();
    --size_;
    if (result.kind == ListenerConnectionSetupActorResultKind::setup
        && result.setup.outcome == ListenerConnectionSetupOutcome::running
        && result_pending_) {
        result_consumed_ = true;
    }
    return result;
}

bool ListenerConnectionSetupActor::try_pop(
    ListenerConnectionSetupActorResult& result) noexcept
{
    std::lock_guard lock(mutex_);
    if (size_ == 0U) {
        return false;
    }
    result = std::move(results_[head_]);
    head_ = (head_ + 1U) % results_.size();
    --size_;
    if (result.kind == ListenerConnectionSetupActorResultKind::setup
        && result.setup.outcome == ListenerConnectionSetupOutcome::running
        && result_pending_) {
        result_consumed_ = true;
    }
    return true;
}

bool ListenerConnectionSetupActor::set_result_ready_handler(
    ResultReadyFunction function, std::shared_ptr<void> context) noexcept
{
    if (function == nullptr || context == nullptr) {
        return false;
    }
    bool notify = false;
    {
        std::lock_guard lock(mutex_);
        if (result_ready_handler_ != nullptr) {
            return false;
        }
        result_ready_handler_ = function;
        result_ready_context_ = std::move(context);
        notify = size_ != 0U || terminal_;
    }
    if (notify) {
        notify_result_ready();
    }
    return true;
}

void ListenerConnectionSetupActor::clear_result_ready_handler() noexcept
{
    std::lock_guard lock(mutex_);
    result_ready_handler_ = nullptr;
    result_ready_context_.reset();
}

bool ListenerConnectionSetupActor::complete_result() noexcept
{
    std::shared_ptr<ListenerConnectionSetupEventSource> source;
    std::optional<std::chrono::microseconds> retry;
    bool acknowledge_inbox = false;
    {
        std::lock_guard lock(mutex_);
        if (terminal_ || !result_pending_ || !result_consumed_
            || source_ == nullptr) {
            return false;
        }
        result_pending_ = false;
        result_consumed_ = false;
        acknowledge_inbox = pending_inbox_acknowledgement_;
        pending_inbox_acknowledgement_ = false;
        retry = pending_retry_delay_;
        pending_retry_delay_.reset();
        source = source_;
    }
    if (retry.has_value()) {
        const ListenerConnectionSetupDispatchStatus status =
            source->arm_retry_at(std::chrono::steady_clock::now() + *retry);
        if (status != ListenerConnectionSetupDispatchStatus::completed) {
            // Once result_pending_ is clear, another worker can end the setup
            // and stop the source while the retry is armed; a retry result
            // holds no inbox acknowledgement to prevent it. finish_failure()
            // leaves an earlier terminal result in place.
            finish_failure(status);
            return ended_without_failure();
        }
    }
    if (acknowledge_inbox) {
        source->acknowledge_inbox();
    }
    if (request_run() == ListenerConnectionSetupDispatchStatus::completed) {
        return true;
    }
    // The retry timer or the acknowledged inbox can run the next turn on
    // another worker before this request. If that turn ended the setup, its
    // terminal result is queued for the consumer and nothing has failed.
    return ended_without_failure();
}

bool ListenerConnectionSetupActor::ended_without_failure() const noexcept
{
    std::lock_guard lock(mutex_);
    return terminal_
        && failure_ == ListenerConnectionSetupDispatchStatus::completed;
}

ListenerConnectionSetupActorSnapshot
ListenerConnectionSetupActor::snapshot() const noexcept
{
    std::lock_guard lock(mutex_);
    return {
        .queued_results = size_,
        .failure = failure_,
        .started = started_,
        .result_pending = result_pending_,
        .terminal = terminal_,
    };
}

void ListenerConnectionSetupActor::run_task(void* context) noexcept
{
    static_cast<ListenerConnectionSetupActor*>(context)->run();
}

void ListenerConnectionSetupActor::source_ready(void* context) noexcept
{
    (void)static_cast<ListenerConnectionSetupActor*>(context)->request_run();
}

ListenerConnectionSetupDispatchStatus
ListenerConnectionSetupActor::request_run() noexcept
{
    std::shared_ptr<ListenerConnectionSetupActor> owner;
    {
        std::lock_guard lock(mutex_);
        if (terminal_) {
            return failure_ == ListenerConnectionSetupDispatchStatus::completed
                ? ListenerConnectionSetupDispatchStatus::stopped
                : failure_;
        }
        pending_ = true;
        if (scheduled_) {
            return ListenerConnectionSetupDispatchStatus::completed;
        }
        scheduled_ = true;
    }
    try {
        owner = shared_from_this();
    } catch (...) {
        finish_failure(ListenerConnectionSetupDispatchStatus::invalid);
        return ListenerConnectionSetupDispatchStatus::invalid;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_) {
        const auto submitted = peer_executor_->submit(
            {.function = run_task, .context = std::move(owner)});
        const auto status =
            submitted == RuntimeWorkExecutor::SubmitStatus::accepted
            ? ListenerConnectionSetupDispatchStatus::completed
            : submitted == RuntimeWorkExecutor::SubmitStatus::full
            ? ListenerConnectionSetupDispatchStatus::full
            : ListenerConnectionSetupDispatchStatus::stopped;
        if (status != ListenerConnectionSetupDispatchStatus::completed)
            finish_failure(status);
        return status;
    }
#endif
    const RuntimeScheduler::SubmitStatus submitted =
        scheduler_->submit(affinity_,
            {
                .function = run_task,
                .context = std::move(owner),
            });
    const ListenerConnectionSetupDispatchStatus status =
        dispatch_status(submitted);
    if (status != ListenerConnectionSetupDispatchStatus::completed) {
        finish_failure(status);
    }
    return status;
}

void ListenerConnectionSetupActor::run() noexcept
{
    {
        std::lock_guard lock(mutex_);
        if (terminal_ || active_thread_ != std::thread::id {}) {
            scheduled_ = false;
            completed_.notify_all();
            return;
        }
        active_thread_ = std::this_thread::get_id();
    }
    for (;;) {
        bool close_requested = false;
        bool blocked = false;
        bool initialize_actor = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        std::optional<ExternalSignOutcome> sign_outcome;
#endif
        {
            std::lock_guard lock(mutex_);
            pending_ = false;
            close_requested = close_requested_;
            blocked = result_pending_;
            initialize_actor = !initialized_;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            if (!close_requested && !blocked && !initialize_actor
                && completed_sign_.has_value()) {
                sign_outcome = std::move(completed_sign_);
                completed_sign_.reset();
                completed_sign_task_.reset();
                active_sign_.reset();
                peer_signing_in_flight_.store(false, std::memory_order_release);
            }
#endif
        }
        if (close_requested) {
            finish_closed();
        } else if (!blocked && initialize_actor) {
            initialize();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        } else if (sign_outcome.has_value()) {
            const auto failure = sign_outcome->status == ExternalSignStatus::ok
                ? PeerAuthenticationHandshake::SignerFailure::none
                : sign_outcome->status == ExternalSignStatus::timeout
                ? PeerAuthenticationHandshake::SignerFailure::timeout
                : PeerAuthenticationHandshake::SignerFailure::failed;
            handle_peer_result(
                peer_authentication_->complete_external_sign(failure,
                    sign_outcome->signature, std::chrono::steady_clock::now()),
                false);
#endif
        } else if (!blocked) {
            drain_source();
        }

        std::lock_guard lock(mutex_);
        if (terminal_) {
            scheduled_ = false;
            active_thread_ = {};
            completed_.notify_all();
            return;
        }
        if (close_requested_) {
            continue;
        }
        if (result_pending_ || !pending_) {
            scheduled_ = false;
            active_thread_ = {};
            return;
        }
    }
}

void ListenerConnectionSetupActor::initialize() noexcept
{
    std::optional<int> rejection_reason;
    {
        std::lock_guard lock(mutex_);
        initialized_ = true;
        rejection_reason = initial_rejection_reason_;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_ && !rejection_reason) {
        handle_peer_result(
            peer_authentication_->start_admitted_listener(
                admission_, std::chrono::steady_clock::now(), peer_deadline_),
            false);
        return;
    }
#endif
    const ListenerConnectionSetupResult started = steps_.dispatch({
        .kind = ListenerConnectionSetupEventKind::start,
    });
    if (started.outcome != ListenerConnectionSetupOutcome::running) {
        handle_result(started, false);
        return;
    }
    if (rejection_reason.has_value()) {
        handle_result(steps_.dispatch({
                          .kind = ListenerConnectionSetupEventKind::reject,
                          .rejection_reason = *rejection_reason,
                      }),
            false);
        return;
    }
    handle_result(steps_.dispatch({
                      .kind = ListenerConnectionSetupEventKind::admit,
                      .handshake = admission_.conclusion.message,
                      .has_handshake = true,
                  }),
        false, &admission_.conclusion.message, &admission_.conclusion.control);
}

void ListenerConnectionSetupActor::drain_source() noexcept
{
    std::shared_ptr<ListenerConnectionSetupEventSource> source;
    {
        std::lock_guard lock(mutex_);
        source = source_;
    }
    ListenerConnectionSetupSourceEvent event;
    while (source != nullptr && source->try_pop(event)) {
        process_source_event(event);
        const ListenerConnectionSetupActorSnapshot state = snapshot();
        if (state.terminal || state.result_pending) {
            return;
        }
    }
}

void ListenerConnectionSetupActor::process_source_event(
    const ListenerConnectionSetupSourceEvent& event) noexcept
{
    switch (event.kind) {
    case ListenerConnectionSetupSourceEventKind::inbox_ready:
        process_inbox();
        return;
    case ListenerConnectionSetupSourceEventKind::retry_timer:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (peer_authentication_) {
            handle_peer_result(
                peer_authentication_->retry(std::chrono::steady_clock::now()),
                false);
            return;
        }
#endif
        handle_result(steps_.dispatch({
                          .kind = ListenerConnectionSetupEventKind::retry_timer,
                      }),
            false);
        return;
    case ListenerConnectionSetupSourceEventKind::overall_timeout:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (peer_authentication_
            && peer_authentication_->awaiting_external_sign()) {
            {
                std::lock_guard lock(mutex_);
                cancel_external_sign_locked();
            }
            const std::array<std::byte, 64> empty_sig {};
            handle_peer_result(
                peer_authentication_->complete_external_sign(
                    PeerAuthenticationHandshake::SignerFailure::timeout,
                    empty_sig, std::chrono::steady_clock::now()),
                false);
            return;
        }
        if (peer_authentication_)
            peer_authentication_->abort();
#endif
        handle_result(
            steps_.dispatch({
                .kind = ListenerConnectionSetupEventKind::overall_timeout,
            }),
            false);
        return;
    case ListenerConnectionSetupSourceEventKind::closed:
        finish_closed();
        return;
    case ListenerConnectionSetupSourceEventKind::failure:
        finish_failure(event.failure);
        return;
    }
}

void ListenerConnectionSetupActor::process_inbox() noexcept
{
    std::shared_ptr<ListenerConnectionSetupEventSource> source;
    {
        std::lock_guard lock(mutex_);
        source = source_;
    }
    if (source == nullptr) {
        finish_failure(ListenerConnectionSetupDispatchStatus::invalid);
        return;
    }
    DatagramEnvelope envelope;
    const InboxPopStatus received =
        inbox_->pop_for(envelope, std::chrono::milliseconds {0});
    if (received == InboxPopStatus::closed) {
        finish_closed();
        return;
    }
    if (received != InboxPopStatus::received) {
        source->acknowledge_inbox();
        return;
    }
    if (envelope.peer != admission_.conclusion.peer) {
        source->acknowledge_inbox();
        return;
    }

    const std::span<const std::byte> bytes =
        std::span {envelope.bytes}.first(envelope.size);
    const DecodeResult packet = decode_packet(bytes);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_) {
        if (packet && packet.packet.kind == PacketKind::data) {
            if (
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                !peer_authentication_->live_ag1() &&
#endif
                !peer_authentication_->defer_publication()
                && packet.packet.data.destination_socket_id == local_socket_id_
                && early_data_.size() < 64) {
                // Early DATA that finds no memory is lost like any datagram.
                try {
                    early_data_.push_back(envelope);
                } catch (...) {
                }
            }
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
            if (ag1_observations_ && peer_authentication_->live_ag1()) {
                const auto& data = packet.packet.data;
                ag1_observations_->count_pre_commit_drop();
                ag1_observations_->record({.child = data.destination_socket_id,
                    .sequence = data.sequence.value(),
                    .message = data.message_number,
                    .stage = ag1::ReceiveObservations::Stage::setup_actor,
                    .boundary = static_cast<std::uint8_t>(data.boundary)});
            }
#endif
            source->acknowledge_inbox();
            return;
        }
        // The channel may forward a duplicate M1 still addressed to the
        // listener's discovery route. Readdress only that outer header.
        if (packet && packet.packet.kind == PacketKind::control
            && packet.packet.control.type == ControlType::handshake
            && packet.packet.control.destination_socket_id
                == admission_.conclusion.control.destination_socket_id) {
            auto handshake = decode_handshake_datagram(bytes);
            if (handshake
                && handshake.message.packet.socket_id
                    == admission_.conclusion.message.packet.socket_id
                && handshake.message.has_peer_authentication) {
                const auto encoded = encode_peer_authentication_datagram(
                    handshake.message.peer_authentication_payload.view(),
                    packet.packet.control.timestamp, local_socket_id_,
                    envelope.bytes);
                if (encoded)
                    envelope.size = encoded.bytes_written;
            }
        }
        handle_peer_result(peer_authentication_->receive(
                               std::span {envelope.bytes}.first(envelope.size),
                               std::chrono::steady_clock::now()),
            true,
            packet && packet.packet.kind == PacketKind::control
                ? &packet.packet.control
                : nullptr,
            envelope.size);
        return;
    }
#endif
    if (!packet || packet.packet.kind != PacketKind::control) {
        source->acknowledge_inbox();
        return;
    }
    if (packet.packet.control.type == ControlType::handshake) {
        const std::uint32_t destination_socket_id =
            packet.packet.control.destination_socket_id;
        if (destination_socket_id != local_socket_id_
            && destination_socket_id
                != admission_.conclusion.control.destination_socket_id) {
            source->acknowledge_inbox();
            return;
        }
        const HandshakeDatagramDecodeResult handshake =
            decode_handshake_datagram(bytes);
        if (!handshake
            || handshake.message.packet.socket_id
                != admission_.conclusion.message.packet.socket_id) {
            source->acknowledge_inbox();
            return;
        }
        handle_result(steps_.dispatch({
                          .kind = ListenerConnectionSetupEventKind::handshake,
                          .handshake = handshake.message,
                          .has_handshake = true,
                      }),
            true, &handshake.message, &handshake.control);
        return;
    }
    if (packet.packet.control.type == ControlType::user_defined) {
        source->acknowledge_inbox();
        return;
    }
    source->acknowledge_inbox();
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
void ListenerConnectionSetupActor::external_sign_ready(
    const std::shared_ptr<void>& context,
    const std::shared_ptr<ExternalSignTask>& task,
    const ExternalSignOutcome& outcome) noexcept
{
    if (context == nullptr) {
        return;
    }
    static_cast<ListenerConnectionSetupActor*>(context.get())
        ->on_external_sign_complete(task, outcome);
}

void ListenerConnectionSetupActor::on_external_sign_complete(
    const std::shared_ptr<ExternalSignTask>& task,
    const ExternalSignOutcome& outcome) noexcept
{
    {
        std::lock_guard lock(mutex_);
        if (terminal_ || close_requested_ || task == nullptr
            || task->cancelled.load(std::memory_order_acquire)
            || (active_sign_ != nullptr && active_sign_ != task)) {
            return;
        }
        completed_sign_task_ = task;
        completed_sign_ = outcome;
    }
    (void)request_run();
}

void ListenerConnectionSetupActor::cancel_external_sign_locked() noexcept
{
    if (active_sign_ != nullptr) {
        active_sign_->cancel();
        active_sign_.reset();
    }
    if (completed_sign_task_ != nullptr) {
        completed_sign_task_->cancel();
        completed_sign_task_.reset();
    }
    completed_sign_.reset();
    peer_signing_in_flight_.store(false, std::memory_order_release);
}

void ListenerConnectionSetupActor::handle_peer_result(
    PeerAuthenticationHandshake::Result result, bool acknowledge_inbox,
    const ControlHeader* control, std::size_t inbound_wire_bytes) noexcept
{
    if (result.pending_sign && !result.failed) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= peer_deadline_) {
            const std::array<std::byte, 64> empty_sig {};
            handle_peer_result(
                peer_authentication_->complete_external_sign(
                    PeerAuthenticationHandshake::SignerFailure::timeout,
                    empty_sig, now),
                acknowledge_inbox, control, inbound_wire_bytes);
            return;
        }
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                peer_deadline_ - now)
                .count();
        const auto timeout_ms = static_cast<std::uint32_t>(
            std::clamp<std::int64_t>(remaining > 0 ? remaining : 1, 1,
                static_cast<std::int64_t>(
                    std::numeric_limits<std::uint32_t>::max())));
        auto signer = peer_authentication_->external_signer();
        peer_signing_in_flight_.store(true, std::memory_order_release);
        auto task = submit_external_peer_auth_sign(std::move(signer),
            std::span {result.sign_message}.first(result.sign_message_size),
            timeout_ms, &ListenerConnectionSetupActor::external_sign_ready,
            shared_from_this(), ExternalSignerRole::listener, affinity_);
        if (task == nullptr) {
            peer_signing_in_flight_.store(false, std::memory_order_release);
            const std::array<std::byte, 64> empty_sig {};
            handle_peer_result(
                peer_authentication_->complete_external_sign(
                    PeerAuthenticationHandshake::SignerFailure::failed,
                    empty_sig, std::chrono::steady_clock::now()),
                acknowledge_inbox, control, inbound_wire_bytes);
            return;
        }
        {
            std::lock_guard lock(mutex_);
            if (terminal_ || close_requested_) {
                task->cancel();
                peer_signing_in_flight_.store(false, std::memory_order_release);
                return;
            }
            if (completed_sign_task_ != task) {
                active_sign_ = std::move(task);
            }
        }
        if (acknowledge_inbox) {
            std::shared_ptr<ListenerConnectionSetupEventSource> source;
            {
                std::lock_guard lock(mutex_);
                source = source_;
            }
            if (source) {
                source->acknowledge_inbox();
            }
        }
        return;
    }
    ListenerConnectionSetupActorResult output;
    output.kind = ListenerConnectionSetupActorResultKind::setup;
    output.failure = ListenerConnectionSetupDispatchStatus::completed;
    output.setup.protocol = ListenerHandshakeProtocol::hsv5;
    output.setup.error = result.error;
    // Serialized actor owns these reads; consumers receive values, never a
    // concurrently queried handshake pointer. No AG1 slot is involved.
    output.peer_observation.selected =
        peer_authentication_->selected_local_identity();
    output.peer_observation.exchange =
        peer_authentication_->exchange_object_id();
    output.peer_observation.crypto = peer_authentication_->crypto_object_id();
    output.peer_observation.gone = result.failed;
    output.peer_observation.private_m3_verified = result.private_m3_verified;
    output.peer_observation.private_changed_m1_refused =
        result.private_changed_m1_refused;
    output.peer_datagrams = std::move(result.outgoing);
    output.peer_datagram_count = result.size;
    output.peer_progress = result.peer_progress;
    output.peer_proof_verified = result.peer_proof_verified;
    output.peer_bad_secret = result.bad_secret;
    output.peer_proof_timed_out = result.proof_timed_out;
    if (result.peer_proof_verified) {
        peer_proof_verified_.store(true, std::memory_order_release);
    }
    output.unauthenticated_credit_bytes =
        result.duplicate_offer_accepted ? inbound_wire_bytes : 0U;
    output.peer_handshake = admission_.conclusion.message;
    output.has_peer_handshake = true;
    output.peer_control = control ? *control : admission_.conclusion.control;
    if (result.private_m3_verified) {
        output.setup.outcome = ListenerConnectionSetupOutcome::closed;
        finish_setup(std::move(output));
        return;
    }
    if (result.failed) {
        output.setup.outcome = ListenerConnectionSetupOutcome::rejected;
        output.setup.rejection_reason = result.signer_failure
                == PeerAuthenticationHandshake::SignerFailure::timeout
            ? ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT
            : result.signer_failure
                == PeerAuthenticationHandshake::SignerFailure::failed
            ? ROBOTWEAX_SRT_REJ_SIGNER_FAILED
            : result.bad_secret ? SRT_REJ_BADSECRET
                                : SRT_REJ_UNSECURE;
        (void)steps_.dispatch(
            {.kind = ListenerConnectionSetupEventKind::start});
        output.setup.hsv5_actions =
            steps_
                .dispatch({.kind = ListenerConnectionSetupEventKind::reject,
                    .rejection_reason = output.setup.rejection_reason})
                .hsv5_actions;
        finish_setup(std::move(output));
        return;
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (result.ready && peer_authentication_->live_ag1()) {
        output.live_ag1_prepared = peer_authentication_->prepared_proof(
            std::chrono::steady_clock::now());
        if (!output.live_ag1_prepared) {
            finish_failure(ListenerConnectionSetupDispatchStatus::invalid);
            return;
        }
        const auto* transport =
            peer_authentication_->transport(std::chrono::steady_clock::now());
        if (!transport || !transport->has_peer_extension_parameters()) {
            finish_failure(ListenerConnectionSetupDispatchStatus::invalid);
            return;
        }
        output.runtime.peer_extension_parameters =
            transport->peer_extension_parameters();
        output.runtime.has_peer_extension_parameters = true;
        output.runtime.peer_flow_window = transport->peer_flow_window();
        output.runtime.peer_identity = transport->peer_identity();
        output.runtime.peer_stream_id = transport->peer_stream_id();
        output.runtime.has_peer_stream_id = transport->has_peer_stream_id();
        output.runtime.packet_filter = transport->negotiated_packet_filter();
        output.setup.outcome = ListenerConnectionSetupOutcome::running;
        // KM ownership transfers only once, after finishing the setup actor.
        finish_setup(std::move(output));
        return;
    }
#endif
    if (result.ready) {
        const auto* transport =
            peer_authentication_->transport(std::chrono::steady_clock::now());
        if (!transport) {
            finish_failure(ListenerConnectionSetupDispatchStatus::invalid);
            return;
        }
        output.setup.outcome = ListenerConnectionSetupOutcome::connected;
        output.runtime.error = Error::none;
        output.runtime.packet_filter = transport->negotiated_packet_filter();
        output.runtime.peer_flow_window = transport->peer_flow_window();
        output.runtime.has_peer_extension_parameters =
            transport->has_peer_extension_parameters();
        if (output.runtime.has_peer_extension_parameters)
            output.runtime.peer_extension_parameters =
                transport->peer_extension_parameters();
        output.runtime.has_peer_stream_id = transport->has_peer_stream_id();
        if (output.runtime.has_peer_stream_id)
            output.runtime.peer_stream_id = transport->peer_stream_id();
        output.runtime.has_peer_group_membership =
            transport->has_peer_group_membership();
        if (output.runtime.has_peer_group_membership) {
            output.runtime.peer_group_membership =
                transport->peer_group_membership();
        }
        output.runtime.standby_rtt_identity = transport->standby_rtt_identity();
        output.runtime.peer_identity = transport->peer_identity();
        if (!peer_authentication_->defer_publication()) {
            output.early_data = std::move(early_data_);
        }
        finish_setup(std::move(output));
        return;
    }
    output.setup.outcome = ListenerConnectionSetupOutcome::running;
    if (result.size != 0 || result.peer_progress || !acknowledge_inbox) {
        publish_running(std::move(output), acknowledge_inbox,
            std::chrono::milliseconds {peer_retry_milliseconds_});
    } else {
        std::shared_ptr<ListenerConnectionSetupEventSource> source;
        {
            std::lock_guard lock(mutex_);
            source = source_;
        }
        if (source)
            source->acknowledge_inbox();
    }
}
#endif

void ListenerConnectionSetupActor::handle_result(
    ListenerConnectionSetupResult result, bool acknowledge_inbox,
    const HandshakeMessage* peer_handshake,
    const ControlHeader* peer_control) noexcept
{
    if (result.outcome == ListenerConnectionSetupOutcome::invalid) {
        finish_failure(ListenerConnectionSetupDispatchStatus::invalid);
        return;
    }
    ListenerConnectionSetupActorResult actor_result {
        .kind = ListenerConnectionSetupActorResultKind::setup,
        .setup = std::move(result),
        .failure = ListenerConnectionSetupDispatchStatus::completed,
    };
    if (actor_result.setup.outcome
        == ListenerConnectionSetupOutcome::connected) {
        actor_result.runtime = steps_.runtime_state();
        if (!actor_result.runtime) {
            finish_failure(ListenerConnectionSetupDispatchStatus::invalid);
            return;
        }
    }
    // A final agreement confirms the admitted conclusion. Publish the
    // negotiation snapshot, including its timestamp, from that conclusion.
    if (peer_handshake != nullptr
        && peer_handshake->packet.request == HandshakeRequest::agreement
        && actor_result.setup.outcome
            == ListenerConnectionSetupOutcome::connected) {
        actor_result.used_admitted_conclusion = true;
        peer_handshake = &admission_.conclusion.message;
        peer_control = &admission_.conclusion.control;
    }
    if (peer_handshake != nullptr) {
        actor_result.peer_handshake = *peer_handshake;
        actor_result.has_peer_handshake = true;
    }
    if (peer_control != nullptr) {
        actor_result.peer_control = *peer_control;
    }
    if (terminal_outcome(actor_result.setup.outcome)) {
        finish_setup(std::move(actor_result));
        return;
    }
    if (!has_actions(actor_result.setup)) {
        if (acknowledge_inbox) {
            std::shared_ptr<ListenerConnectionSetupEventSource> source;
            {
                std::lock_guard lock(mutex_);
                source = source_;
            }
            if (source != nullptr) {
                source->acknowledge_inbox();
            }
        }
        return;
    }
    const std::optional<std::chrono::microseconds> retry =
        retry_delay(actor_result.setup);
    publish_running(std::move(actor_result), acknowledge_inbox, retry);
}

void ListenerConnectionSetupActor::publish_running(
    ListenerConnectionSetupActorResult result, bool acknowledge_inbox,
    std::optional<std::chrono::microseconds> retry) noexcept
{
    ListenerConnectionSetupDispatchStatus failure =
        ListenerConnectionSetupDispatchStatus::full;
    bool published = false;
    {
        std::lock_guard lock(mutex_);
        if (terminal_) {
            return;
        }
        if (result_pending_) {
            failure = ListenerConnectionSetupDispatchStatus::invalid;
        } else if (size_ != results_.size()) {
            results_[(head_ + size_) % results_.size()] = std::move(result);
            ++size_;
            result_pending_ = true;
            result_consumed_ = false;
            pending_inbox_acknowledgement_ = acknowledge_inbox;
            pending_retry_delay_ = retry;
            published = true;
        }
    }
    if (published) {
        ready_.notify_one();
        notify_result_ready();
        return;
    }
    finish_failure(failure);
}

void ListenerConnectionSetupActor::finish_setup(
    ListenerConnectionSetupActorResult result) noexcept
{
    finish(std::move(result));
}

void ListenerConnectionSetupActor::finish_failure(
    ListenerConnectionSetupDispatchStatus failure) noexcept
{
    finish({
        .kind = ListenerConnectionSetupActorResultKind::failure,
        .failure = failure,
    });
}

void ListenerConnectionSetupActor::finish_closed() noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_)
        peer_authentication_->abort();
#endif

    ListenerConnectionSetupResult result = steps_.dispatch({
        .kind = ListenerConnectionSetupEventKind::close,
    });
    if (result.outcome == ListenerConnectionSetupOutcome::invalid) {
        result = {
            .outcome = ListenerConnectionSetupOutcome::closed,
            .protocol = steps_.protocol(),
        };
    }
    finish({
        .kind = ListenerConnectionSetupActorResultKind::setup,
        .setup = std::move(result),
        .failure = ListenerConnectionSetupDispatchStatus::completed,
    });
}

void ListenerConnectionSetupActor::finish(
    ListenerConnectionSetupActorResult terminal) noexcept
{
    std::shared_ptr<ListenerConnectionSetupEventSource> source;
    {
        std::lock_guard lock(mutex_);
        if (terminal_) {
            return;
        }
        terminal_ = true;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        cancel_external_sign_locked();
#endif
        failure_ =
            terminal.kind == ListenerConnectionSetupActorResultKind::failure
            ? terminal.failure
            : ListenerConnectionSetupDispatchStatus::completed;
        head_ = 0U;
        size_ = 1U;
        result_pending_ = false;
        result_consumed_ = false;
        pending_inbox_acknowledgement_ = false;
        pending_retry_delay_.reset();
        results_[0] = std::move(terminal);
        source = std::move(source_);
    }
    if (source != nullptr) {
        source->clear_event_ready_handler();
        source->stop();
    }
    ready_.notify_all();
    completed_.notify_all();
    notify_result_ready();
}

void ListenerConnectionSetupActor::notify_result_ready() noexcept
{
    ResultReadyFunction handler = nullptr;
    std::shared_ptr<void> context;
    {
        std::lock_guard lock(mutex_);
        handler = result_ready_handler_;
        context = result_ready_context_;
    }
    if (handler != nullptr && context != nullptr) {
        handler(context.get());
    }
}

std::optional<std::chrono::microseconds>
ListenerConnectionSetupActor::retry_delay(
    const ListenerConnectionSetupResult& result) noexcept
{
    for (std::size_t index = 0; index < result.hsv5_actions.size; ++index) {
        const HandshakeAction& action = result.hsv5_actions.values[index];
        if (action.kind == HandshakeActionKind::arm_timer) {
            return std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::milliseconds {action.timeout_milliseconds});
        }
    }
    return std::nullopt;
}

bool ListenerConnectionSetupActor::has_actions(
    const ListenerConnectionSetupResult& result) noexcept
{
    return result.hsv5_actions.size != 0U;
}

bool ListenerConnectionSetupActor::terminal_outcome(
    ListenerConnectionSetupOutcome outcome) noexcept
{
    return outcome == ListenerConnectionSetupOutcome::connected
        || outcome == ListenerConnectionSetupOutcome::rejected
        || outcome == ListenerConnectionSetupOutcome::failed
        || outcome == ListenerConnectionSetupOutcome::closed
        || outcome == ListenerConnectionSetupOutcome::timed_out;
}

} // namespace robotweax::srt::compat
