#pragma once

#include <memory>

#include "bcpid.hh"

namespace ibs {
    class phys_counter_spec_factory final
        : public bcpid_phys_counter_spec_factory {
    	DISABLE_COPY_MOVE(phys_counter_spec_factory);

        public:
     	std::unique_ptr<bcpid_phys_counter_spec> parse(
    	    const std::unordered_map<std::string, std::string> &)
    	    const noexcept override;

    	explicit phys_counter_spec_factory() = default;
    	~phys_counter_spec_factory() = default;
    };
}