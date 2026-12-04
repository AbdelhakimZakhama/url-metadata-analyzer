# app/controllers/wayback_controller.rb
class WaybackController < ApplicationController
  def status
    domain = params[:domain]
    status_file = Rails.root.join('tmp', "wayback_status_#{domain.parameterize}.json")
    
    if File.exist?(status_file)
      render json: JSON.parse(File.read(status_file))
    else
      render json: { 
        error: "No active processing found for #{domain}",
        suggestion: "Start processing first with POST /wayback/process?domain=#{domain}"
      }, status: :not_found
    end
  end

  def process
    domain = params[:domain]
    if WaybackProcessor.process(domain)
      render json: { message: "Started processing for #{domain}", status_check_url: "/wayback/status?domain=#{domain}" }
    else
      render json: { error: "Failed to start processing" }, status: :unprocessable_entity
    end
  rescue => e
    render json: { error: e.message }, status: :internal_server_error
  end
end